"""Reacquire one GitHub-hosted result at a time. Never extract or execute an archive."""

import hashlib
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from toolchain import artifacts
from toolchain.trials.channel import identity, require
from toolchain.trials.judge.records import checksum, direct, sha, sub, tree

from . import sources as s

BLOCK = 1024**2
PACKAGE = "adjudication-1"


def entries(raw):
    """Only GNU sha256sum's literal two-space form, without escaping."""
    entries = {}
    require(raw.endswith(b"\n"), "unterminated checksum file")
    for line in raw.decode().splitlines():
        pin, key = line.split("  ", 1)
        require(key not in entries, "repeated manifest member")
        entries[key] = checksum(pin)
    return entries


def hosted(origin):
    """IDs and job names are checked against the exact attempt, never a 'latest' URL."""
    role = origin.get("role")
    study = role in s.TRIALS
    ident = s.positive(origin["run"])
    root = f"runs/{ident}"
    run = artifacts.api(root)
    require(
        run["id"] == ident
        and run["head_sha"] == origin["control"]
        and "refs/heads/" + run["head_branch"] == origin["ref"]
        and run["path"] == origin["workflow"]
        and run["event"] == "push"
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == artifacts.REPO
        and run["repository"]["id"] == run["head_repository"]["id"] == 1503483368
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["actor"]["id"] == run["triggering_actor"]["id"] == 2321124
        and run["run_attempt"] == 1
        and run["status"] == "completed"
        and run["conclusion"] in ("success", "failure"),
        "untrusted or unfinished hosted run",
    )
    page = artifacts.api(root + "/attempts/1/jobs?per_page=100")
    jobs = {j["name"]: j for j in page["jobs"]}
    require(
        len(jobs) == len(page["jobs"]) == page["total_count"], "ambiguous job roster"
    )
    if study:
        name, artifact = f"session ({origin['trial']})", f"trial-{origin['trial']}-1"
        required = {name, "registry"}
    elif role is not None:
        name, artifact = "evaluate", "qualification-1"
        required = {"admit", "begin", "evaluate", "finish"}
        require(
            set(jobs) == required and run["conclusion"] == "success",
            "failed qualification",
        )
    else:
        name, artifact = "adjudicate", PACKAGE
        required = {name}
        require(set(jobs) == required, "unexpected adjudication jobs")
    for key in required:
        j = jobs[key]
        require(
            j["run_id"] == ident
            and j["head_sha"] == origin["control"]
            and j["status"] == "completed"
            and j["run_attempt"] == 1
            and j["labels"] == ["ubuntu-24.04"]
            and j["conclusion"] == ("success" if role else run["conclusion"]),
            "untrusted or unsuccessful worker",
        )
    job = jobs[name]
    if not role:
        steps = {v["name"]: v["conclusion"] for v in job["steps"]}
        require(
            steps["Preserve adjudicator records"] == "success"
            and steps["Seal adjudicator records"] == "success"
            and steps["Evaluate in isolation"] == run["conclusion"],
            "inconsistent worker result",
        )
    page = artifacts.api(root + "/artifacts?per_page=100")
    require(len(page["artifacts"]) == page["total_count"], "incomplete artifact roster")
    [item] = [a for a in page["artifacts"] if a["name"] == artifact]
    linked = item["workflow_run"]
    require(
        linked["id"] == ident
        and linked["head_sha"] == origin["control"]
        and linked["head_branch"] == run["head_branch"]
        and linked["repository_id"] == linked["head_repository_id"] == 1503483368
        and item["expired"] is False,
        "expired or unrelated artifact",
    )
    meta = {k: item[k] for k in ("name", "id", "digest", "size_in_bytes")}
    s.artifact(meta, artifact)
    require(
        origin.get("artifact", meta) == meta
        and origin.get("job", job["id"]) == job["id"],
        "job or artifact changed",
    )
    return {
        "job": job["id"],
        "artifact": meta,
        "conclusion": job["conclusion"],
        "started": job["started_at"],
        "completed": job["completed_at"],
        "url": job["html_url"],
    }


def unzip(payload, info, member, dest):
    require(
        direct(payload).stat().st_size == info["size_in_bytes"]
        and "sha256:" + sha(payload) == info["digest"],
        "mismatched raw ZIP",
    )
    with zipfile.ZipFile(payload) as archive:
        [item] = archive.infolist()
        require(
            item.orig_filename == member
            and not item.flag_bits & 1
            and not item.is_dir()
            and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
            and 0 < item.file_size <= 64 << 30
            and shutil.disk_usage(dest.parent).free > item.file_size + 256 * BLOCK,
            "invalid payload or insufficient workspace",
        )
        with archive.open(item) as src, dest.open("xb") as file:
            shutil.copyfileobj(src, file, BLOCK)
    require(dest.stat().st_size == item.file_size, "truncated archive")


def download(origin, dest, member, keep=False):
    host = hosted(origin)
    info = host["artifact"]
    path = dest.parent / "archive.zip"
    require(
        shutil.disk_usage(dest.parent).free > info["size_in_bytes"] + 256 * BLOCK,
        "workspace full",
    )
    with path.open("xb") as file:
        subprocess.run(
            ["gh", "api", f"repos/{artifacts.REPO}/actions/artifacts/{info['id']}/zip"],
            stdin=subprocess.DEVNULL,
            stdout=file,
            timeout=1200,
            check=True,
        )
    unzip(path, info, member, dest)
    if not keep:
        path.unlink()
    require(hosted(origin) == host, "acquisition changed during transfer")
    pin = sha(dest)
    require(pin == origin.get("archiveSha256", pin), "different compressed archive")
    return {**host, "archiveSha256": pin}


def scan(stream, folder, roots, select, *, directories=False):
    """No tar extraction. Refuse aliases, links, sparse entries and missing manifest data."""
    direct(folder, True)
    names, files, size = set(), {}, 0
    with tarfile.open(fileobj=stream, mode="r|", bufsize=BLOCK) as archive:
        for item in archive:
            name = item.name
            path = Path(name)
            require(
                path.parts
                and path.as_posix() == name
                and not path.is_absolute()
                and (name == "checksums.txt" or path.parts[0] in roots)
                and ".." not in path.parts
                and "\\" not in name
                and name.isprintable()
                and len(name) <= 4096
                and name not in names
                and len(names) < 500_000
                and item.size >= 0
                and size + item.size <= 64 << 30,
                "invalid archive name, duplicate or size",
            )
            names.add(name)
            if (
                directories
                and item.isdir()
                and name != "checksums.txt"
                and not item.size
            ):
                continue
            require(
                item.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                and not item.issparse()
                and not item.linkname,
                "non-regular archive member",
            )
            size += item.size
            h = hashlib.sha256()
            count = 0
            with ExitStack() as stack:
                reader = stack.enter_context(archive.extractfile(item))
                writer = None
                if name == "checksums.txt" or select(name):
                    key = folder / path
                    key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    writer = stack.enter_context(key.open("xb"))
                while block := reader.read(BLOCK):
                    count += len(block)
                    h.update(block)
                    if writer:
                        writer.write(block)
            require(count == item.size, "incomplete archive")
            files[name] = h.hexdigest()
        padding = 0
        while block := archive.fileobj.read(BLOCK):
            padding += len(block)
            require(
                not block.strip(b"\0") and padding <= 2 * BLOCK,
                "unread trailing archive data",
            )
    manifest = files.pop("checksums.txt")
    require(
        files and files == entries((folder / "checksums.txt").read_bytes()),
        "archive and manifest differ",
    )
    return manifest, files


def stream(archive, *args, **kwargs):
    with subprocess.Popen(
        ["/usr/bin/zstd", "-dqc", "--", direct(archive)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        env={},
    ) as proc:
        try:
            result = scan(proc.stdout, *args, **kwargs)
            require(proc.wait() == 0, "decompression failed")
            return result
        finally:
            proc.stdout.close()
            if proc.poll() is None:
                proc.kill()


@contextmanager
def temporary(parent):
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        yield Path(tmp)


def stage(row, target):
    role = row["role"]
    s.validate(role, row)
    study = role in s.TRIALS
    prefix = row["directory"] + "/"
    retain = s.sidecars(row)
    with temporary(target.parent) as tmp:
        path = tmp / "input.tar.zst"
        host = download(
            row, path, "session.tar.zst" if study else "qualification.tar.zst"
        )
        ledger, files = stream(
            path,
            tmp,
            {"state", "evidence"} if study else {"evidence"},
            lambda k: k in retain or k.startswith(prefix),
            directories=not study,
        )
        require(
            ledger == row["manifestSha256"]
            and retain <= files.keys()
            and len(files) == row.get("files", len(files)),
            "wrong protected source archive",
        )
        selected = sub(files, prefix)
        source = direct(tmp / row["directory"], True)
        require(
            not target.exists()
            and not target.is_symlink()
            and selected == tree(source),
            "incomplete run inventory",
        )
        evidence = s.reconcile(tmp, source, row, selected)
        source.rename(target)
    return {**evidence, "host": host, "sidecars": {k: files[k] for k in sorted(retain)}}


def package(origin, target, keep=False):
    """Reacquire a trusted adjudication, including its whole operator/state inventory."""
    path = target / "package.tar.zst"
    host = download(origin, path, "package.tar.zst", keep)
    ledger, files = stream(path, target, {"package"}, lambda _: True)
    require(
        ledger == origin.get("manifestSha256", ledger)
        and sub(files, "package/") == tree(target / "package"),
        "different authenticated package",
    )
    return {**host, "manifestSha256": ledger}


def assert_runs(rows, records, root):
    require(
        records.keys() == rows.keys()
        and all(records[k]["filesSha256"] == identity(tree(root / k)) for k in rows),
        "stale or mixed source run",
    )
    old, new = records["extension"], records["replay"]
    require(
        new["originalSha256"] == old["issuanceSha256"]
        and all(new[k] == old[k] for k in ("projectionSha256", "sdkSha256")),
        "replay was not tied to original issuance",
    )
