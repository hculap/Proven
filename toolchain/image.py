"""Digest the guest's read-only system files, apart from kernel mounts.

The image identity covers file modes, symlinks, paths and SHA-256 contents.
The VM kernel, CPU, workspace and downloaded tools have separate records.
"""

import hashlib
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def inventory(pool):
    seen = {}

    def walk(p):
        s = p.lstat()
        if stat.S_ISLNK(s.st_mode):
            data = ["link", os.readlink(p)]
        elif stat.S_ISDIR(s.st_mode):
            data = ["directory"]
        elif stat.S_ISREG(s.st_mode):
            key = (s.st_dev, s.st_ino)
            if key not in seen:
                seen[key] = pool.submit(digest, p)
            data = ["file", s.st_size, seen[key]]
        else:
            raise OSError("unexpected special image file: " + str(p))
        yield [str(p), oct(stat.S_IMODE(s.st_mode)), *data]
        if stat.S_ISDIR(s.st_mode):
            for entry in sorted(p.iterdir()):
                yield from walk(entry)

    for root in ["/bin", "/etc", "/lib", "/lib64", "/sbin", "/usr"]:
        yield from walk(Path(root))


def main():
    if os.getuid() == 0 or Path.cwd() != Path(
        "/home/runner/work/Proven/Proven/out/build"
    ):
        raise SystemExit("use the private guest via toolchain/guest.sh")
    path = Path("evidence/guest-image.jsonl")
    h = hashlib.sha256()
    with path.open("xb") as file:
        with ThreadPoolExecutor(max_workers=12) as pool:
            records = list(inventory(pool))
        for record in records:
            if record[2] == "file":
                record[-1] = record[-1].result()
            line = (json.dumps(record, separators=(",", ":")) + "\n").encode()
            file.write(line)
            h.update(line)
    entry = f"{h.hexdigest()}  {path}\n"
    print(entry, end="", flush=True)
    Path("evidence/guest-image.sha256").write_text(entry)


if __name__ == "__main__":
    main()
