"""Verify the entire installed observation. Materialize inert records only."""

import hashlib
import stat
import subprocess
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext

from toolchain.cli.prepare import direct, relative, require, sha

LIMIT = 1024**3
MEMBER = "installed-controls.tar.zst"


def keep(path):
    if path == "checksums.txt" or path.startswith("evidence/"):
        return True
    if path.startswith("state/cache/"):
        return "/checker/" in path or "/latest/" in path
    if not path.startswith("state/guest/"):
        return path == "state/primary.json"
    if "/out/" not in path:
        return True
    return (
        any(k in path for k in ("/acceptance/", "/strict/", "/bin/", "/build/link/products/"))
        or path.endswith(
            ("/result.json", "/state.json", "/report.json", "/bindings.json", "/out/openapi.json")
        )
        or "/check/link/" in path
        and not path.endswith(("/events.jsonl", "/spawns.json"))
    )


def scan(stream, folder):
    """Hash every member including the large action logs we leave compressed."""
    data = {}
    total = retained = 0
    with tarfile.open(fileobj=stream, mode="r|", bufsize=1 << 20) as tar:
        for item in tar:
            path = relative(item.name)
            require(
                item.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                and not item.linkname
                and not item.issparse()
                and path not in data
                and (path == "checksums.txt" or path.startswith(("evidence/", "state/")))
                and not path.startswith(("state/tmp/", "state/guest/home/")),
                "unexpected installed archive member",
            )
            total += item.size
            require(
                len(path) <= 1024
                and len(data) < 100_000
                and 0 <= item.size < 2 * LIMIT
                and total <= 32 * LIMIT,
                "installed archive bounds exceeded",
            )
            h = hashlib.sha256()
            dest = None
            if keep(path):
                retained += item.size + 4096
                require(retained <= 128 << 20, "oversize installed observations")
                dest = folder / path
                dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            size = 0
            with tar.extractfile(item) as raw, dest.open("xb") if dest else nullcontext() as target:
                while block := raw.read(1 << 20):
                    h.update(block)
                    size += len(block)
                    if target:
                        target.write(block)
            require(size == item.size, "short installed archive member")
            if dest:
                dest.chmod(0o400)
            data[path] = h.hexdigest()
        # TarFile stops at the first zero header. Include any buffered tail.
        require(not any(tar.fileobj.buf), "foreign data after tar terminator")
    while block := stream.read(1 << 20):
        require(not any(block), "foreign data after tar terminator")
    manifest = data.pop("checksums.txt")
    expected = b"".join(f"{h}  {p}\n".encode() for p, h in sorted(data.items()))
    require(
        data and (folder / "checksums.txt").read_bytes() == expected,
        "incomplete or inconsistent installed manifest",
    )
    return data, {
        "members": len(data),
        "totalBytes": total,
        "manifest": manifest,
        "retainedStorage": retained,
    }


def decompress(source, folder):
    """Stream a single CRC-checked ZIP member without retaining a second package."""
    result = hashlib.sha256()
    with subprocess.Popen(
        ["/usr/bin/zstd", "--long=27", "-dqc"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/bin:/bin"},
    ) as decoder:

        def copy():
            with decoder.stdin as sink:
                while block := source.read(1 << 20):
                    result.update(block)
                    sink.write(block)

        with ThreadPoolExecutor(max_workers=1) as pool:
            writer = pool.submit(copy)
            try:
                data, counts = scan(decoder.stdout, folder)
            except BaseException:
                decoder.kill()
                raise
            finally:
                decoder.stdout.close()
            writer.result()
        require(decoder.wait() == 0, "invalid or interrupted Zstandard stream")
    return data, counts, result.hexdigest()


def unpack(path, archive, folder):
    expected = archive["digest"]
    require(
        0 < direct(path).stat().st_size == archive["size_in_bytes"] <= LIMIT
        and path.stat().st_nlink == 1
        and "sha256:" + sha(path) == expected,
        "unmatched installed ZIP digest",
    )
    with zipfile.ZipFile(path) as zipped:
        require(len(zipped.infolist()) == 1, "unexpected installed ZIP roster")
        entry = zipped.infolist()[0]
        require(
            entry.filename == entry.orig_filename == MEMBER
            and not entry.is_dir()
            and not entry.flag_bits & 1
            and stat.S_IFMT(entry.external_attr >> 16) in (0, stat.S_IFREG)
            and 0 < entry.file_size <= LIMIT,
            "unexpected installed ZIP payload",
        )
        with zipped.open(entry) as source:
            data, counts, pin = decompress(source, folder)
            require(source.tell() == entry.file_size, "short installed observation")
    require("sha256:" + sha(path) == expected, "changed installed ZIP")
    return data, counts, {"archiveBytes": entry.file_size, "archiveSha256": pin}
