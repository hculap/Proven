"""Hash every artifact member while retaining the decision and process evidence locally."""

import hashlib
import re
import subprocess
import tarfile
from pathlib import Path

from toolchain.trials.archive import entries
from toolchain.trials.channel import require
from toolchain.trials.judge.records import direct

SUBJECT = re.compile(r"state/guest/[a-z][a-z0-9_-]{0,63}/(.*)")
RUN = re.compile(r"out/p-[0-9a-f]{32}/(.*)")
GRANT = re.compile(
    r"state/operator/issued/[0-9a-f]{64}/(authority\.json|authority\.sha256|bundle/operator/issuance\.json)"
)


def keep(name):
    if name in {"checksums.txt", "state/archive-identity.txt"} or GRANT.fullmatch(name):
        return True
    if name.startswith("evidence/"):
        return (
            not name.startswith("evidence/signed-release/")
            or name == "evidence/signed-release/identity.json"
        )
    app = SUBJECT.fullmatch(name)
    if not app or name.startswith(("state/guest/cache/", "state/guest/home/")):
        return False
    key = app.group(1)
    if not key.startswith("out/"):
        return True
    run = RUN.fullmatch(key)
    if not run:
        return False
    key = run.group(1)
    return (
        "/" not in key
        or key.startswith(("source/", "generated/", "bin/", "acceptance/", "strict/"))
        or key in {"build/link/engine.json", "mutations/observations.json"}
    )


def inspect(archive, folder, compact):
    direct(archive)
    direct(folder.parent, True)
    folder.mkdir(mode=0o700)
    hashes = {}
    size = retained = 0
    with subprocess.Popen(
        ["zstd", "-dqc", "--", archive], stdout=subprocess.PIPE
    ) as decompress:
        try:
            with tarfile.open(fileobj=decompress.stdout, mode="r|") as files:
                for entry in files:
                    name = entry.name
                    path = Path(name)
                    require(
                        entry.isreg()
                        and not entry.issparse()
                        and not path.is_absolute()
                        and path.parts
                        and path.parts[0] in {"state", "evidence", "checksums.txt"}
                        and ".." not in path.parts
                        and path.as_posix() == name
                        and not any(c in name for c in ("\\", "\n", "\r", "\0"))
                        and name not in hashes
                        and len(hashes) < 500_000
                        and entry.size >= 0
                        and size + entry.size <= 64 << 30,
                        "unsupported, duplicated or excessive archive member",
                    )
                    writer = None
                    if not compact or keep(name):
                        target = folder / path
                        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                        writer = target.open("xb")
                        retained += entry.size
                    h = hashlib.sha256()
                    seen = 0
                    try:
                        with files.extractfile(entry) as stream:
                            while chunk := stream.read(1024 * 1024):
                                h.update(chunk)
                                seen += len(chunk)
                                if writer is not None:
                                    writer.write(chunk)
                    finally:
                        if writer is not None:
                            writer.close()
                    require(entry.size == seen, "incomplete tar member")
                    size += seen
                    hashes[name] = h.hexdigest()
            while chunk := decompress.stdout.read(1024 * 1024):
                require(not any(chunk), "unread trailing archive data")
            require(decompress.wait() == 0, "archive decompression failed")
        finally:
            decompress.stdout.close()
            if decompress.poll() is None:
                decompress.kill()
                decompress.wait()
    total = hashes.pop("checksums.txt")
    require(
        hashes == entries((folder / "checksums.txt").read_bytes())
        and "state/archive-identity.txt" in hashes
        and any(k.startswith("evidence/") for k in hashes),
        "changed files or absent archive evidence",
    )
    return total, len(hashes), size, retained
