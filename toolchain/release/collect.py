"""Import GitHub-hosted release evidence from authenticated local files without executing it."""

import argparse
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import traceback
import zipfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import products
import review
import trust
from common import REPO, checksum, direct, fresh, local, read, require, sha, write

STARTER = "evidence/exercise/result/capture/starter"


def stream(src, dst, length):
    with src, dst.open("xb") as target:
        shutil.copyfileobj(src, target, length=1 << 20)
        require(target.tell() == length, "truncated file")


def unpack(archive, out):
    """Match original starter modes for the observer. No links, special files or executable payloads."""
    seen = set()
    fresh(out)
    with subprocess.Popen(["zstd", "-dqc", "--", direct(archive)], stdout=subprocess.PIPE) as decompress:
        try:
            with tarfile.open(fileobj=decompress.stdout, mode="r|") as tape:
                for item in tape:
                    name = item.name
                    path = local(out, name)
                    require(
                        (name in ("checksums.txt", "evidence") or name.startswith("evidence/"))
                        and name not in seen,
                        "unexpected or duplicate record",
                    )
                    seen.add(name)
                    if item.isdir():
                        path.mkdir(exist_ok=True, parents=True)
                    else:
                        require(
                            item.isreg() and not item.issparse() and item.size >= 0, "link or special file"
                        )
                        path.parent.mkdir(exist_ok=True, parents=True)
                        stream(tape.extractfile(item), path, item.size)
                    if name == STARTER or name.startswith(STARTER + "/"):
                        require(
                            item.mode in ((0o700, 0o750, 0o755) if item.isdir() else (0o600, 0o640, 0o644)),
                            "unexpected starter permissions",
                        )
                        path.chmod(item.mode)
            while tail := decompress.stdout.read(65536):
                require(not any(tail), "unexpected trailing data")
            require(decompress.wait() == 0, "invalid compression")
        finally:
            decompress.stdout.close()
            if decompress.poll() is None:
                decompress.kill()
    return review.originals(out)


def files(at, source, inner=None):
    seen = set()
    fresh(at)
    with zipfile.ZipFile(direct(source)) as z:
        for record in z.infolist():
            rel = record.filename
            dest = local(at, rel)
            kind = stat.S_IFMT(record.external_attr >> 16)
            require(
                rel not in seen
                and len(dest.relative_to(at).parts) == 1
                and not record.is_dir()
                and kind in (0, stat.S_IFREG)
                and not record.flag_bits & 1
                and (inner is None or rel == inner),
                "unexpected ZIP path or mode",
            )
            seen.add(rel)
            stream(z.open(record), dest, record.file_size)
    require(seen, "empty artifact")


def inputs(source, number, attempt, *, signer=REPO):
    run = read(source / "run.json")
    plan = read(source / "plan.json")
    ref = trust.tag(plan["version"], plan["sequence"])
    require(
        trust.number(number)
        and trust.number(attempt)
        and run["id"] == number
        and run["run_attempt"] == attempt
        and run["head_sha"] == plan["revision"]
        and run["head_branch"] == ref
        and run["event"] == "push"
        and run["status"] == "completed"
        and run["conclusion"] in ("success", "failure")
        and run["path"] == trust.WORKFLOW
        and run["actor"]["login"] == run["triggering_actor"]["login"] == "hculap"
        and run["repository"]["full_name"] == run["head_repository"]["full_name"] == trust.NAME
        and run["repository"]["id"] == run["head_repository"]["id"] == 1503483368
        and run["repository"]["owner"]["id"] == 2321124
        and subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=signer, text=True).strip()
        == plan["revision"]
        and sha(source / "review-source.txt") == plan["reviewSha256"]
        and sha(signer / trust.WORKFLOW) == plan["workflowSha256"],
        "wrong candidate or incomplete submission",
    )
    detail = read(source / "artifacts.json")
    require(detail["total_count"] == len(detail["artifacts"]), "supply the complete artifacts response")
    index = review.reproduce.rows(detail["artifacts"], "name")
    names = {
        "anchor": "anchor",
        "review": "review",
        "signature-check": "verified-release",
        "publication": "publication",
    }
    todo = {k: (path, None) for k, path in names.items()}
    for job, path in review.families(plan["previousPolicy"] is not None):
        build = job in products.LANES
        key = ("compiler-" if build else "observation-") + job
        todo[key] = (path, ("distribution" if build else job) + ".tar.zst")
    ids = set()
    for prefix, (path, tar) in todo.items():
        name = prefix + "-" + str(attempt)
        file = index[name]
        ref = file["workflow_run"]
        require(
            ref["id"] == number
            and ref["head_sha"] == run["head_sha"]
            and ref["head_repository_id"] == ref["repository_id"] == 1503483368
            and trust.number(file["id"])
            and file["id"] not in ids
            and file["digest"].startswith("sha256:")
            and trust.number(file["size_in_bytes"]),
            "unrelated GitHub artifact",
        )
        ids.add(file["id"])
        yield (
            name,
            {
                "id": file["id"],
                "path": path,
                "archive": tar,
                "bytes": file["size_in_bytes"],
                "sha256": checksum(file["digest"].removeprefix("sha256:")),
            },
        )


def stage(source, plan, root):
    fresh(root)
    raw = fresh(root / "records")
    for item in ("run.json", "plan.json", "jobs.json", "artifacts.json", "review-source.txt"):
        products.copy(source / item, root / item, sha(source / item))
    for folder in ("first", "second"):
        fresh(root / folder)
    for name, row in plan.items():
        zip_path = local(source, str(row["id"]) + ".zip")
        require(
            sha(zip_path) == row["sha256"] and zip_path.stat().st_size == row["bytes"],
            "altered GitHub download " + name,
        )
        out = local(root, row["path"])
        if row["archive"] is None:
            files(out, zip_path)
        else:
            interior = local(raw, name)
            files(interior, zip_path, row["archive"])
            archive = interior / row["archive"]
            row["archiveSha256"] = sha(archive)
            row["inventorySha256"] = unpack(archive, out)
        print("Checked", name, flush=True)
    file = root / "imports.json"
    print("Transfer records", write(file, plan))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--run", type=int, required=True)
    parser.add_argument("--attempt", type=int, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        base = direct(args.input, True)
        plan = dict(inputs(base, args.run, args.attempt))
        if args.out:
            stage(base, plan, args.out)
        else:
            for name, row in plan.items():
                print(row["id"], row["sha256"], row["bytes"], name, sep="\t")
        return 0
    except (
        OSError,
        ValueError,
        KeyError,
        AttributeError,
        RuntimeError,
        zipfile.BadZipFile,
        tarfile.TarError,
    ):
        traceback.print_exc()
        return 6


if __name__ == "__main__":
    sys.exit(main())
