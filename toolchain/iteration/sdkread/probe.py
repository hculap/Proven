"""Time the SHA-256 passes over one unpacked SDK. An engineering measurement only.

It compares worker counts, a pass without the content-addressed library
cache, a pass after the page cache was dropped, and passes after a private
copy of the library cache competes for memory. No proof runs here.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from multiprocessing import Pool
from pathlib import Path

LARGE = 1 << 24


def digest(path):
    with open(path, "rb", buffering=0) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def batch(paths):
    return [digest(path) for path in paths]


def roster(root):
    rows = []
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            stat = os.lstat(path)
            if not os.path.islink(path):
                rows.append((stat.st_size, path))
    return sorted(rows, reverse=True)


def passes(rows, workers):
    """Large files one by one, the rest in batches. The order is by size."""
    jobs = [[path] for size, path in rows if size >= LARGE]
    small = [path for size, path in rows if size < LARGE]
    jobs += [small[i : i + 256] for i in range(0, len(small), 256)]
    begin = time.monotonic()
    if workers == 1:
        count = sum(len(batch(job)) for job in jobs)
    else:
        with Pool(workers) as pool:
            begin = time.monotonic()
            count = sum(len(done) for done in pool.imap_unordered(batch, jobs))
    elapsed = time.monotonic() - begin
    assert count == len(rows)
    return elapsed


def main():
    sdk, scratch, output = (Path(name).resolve() for name in sys.argv[1:])
    begin = time.monotonic()
    rows = roster(sdk)
    walked = time.monotonic() - begin
    cas = str(sdk / "lib/upstream-cache/cas") + "/"
    rest = [row for row in rows if not row[1].startswith(cas)]
    result = {
        "format": "proven.sdk-read-probe.v1",
        "releaseCredit": False,
        "cpus": os.cpu_count(),
        "files": len(rows),
        "bytes": sum(size for size, _ in rows),
        "withoutCasFiles": len(rest),
        "withoutCasBytes": sum(size for size, _ in rest),
        "walkSeconds": walked,
        "passes": [],
    }

    def measure(label, chosen, workers):
        row = {
            "label": label,
            "workers": workers,
            "seconds": passes(chosen, workers),
            "memory": Path("/proc/meminfo").read_text().splitlines()[:5],
        }
        result["passes"].append(row)
        print(f"{label:28} {workers} workers {row['seconds']:7.2f} s", flush=True)

    def drop():
        subprocess.run(["sudo", "sync"], check=True)
        command = ["sudo", "sysctl", "-q", "vm.drop_caches=3"]
        subprocess.run(command, check=True)

    measure("first", rows, 4)
    for workers in (1, 2, 4, 8, 4):
        measure("warm", rows, workers)
    for workers in (1, 4):
        measure("warm without cas", rest, workers)
    drop()
    measure("dropped", rows, 4)
    begin = time.monotonic()
    shutil.copytree(sdk / "lib/upstream-cache", scratch / "cache")
    result["copySeconds"] = time.monotonic() - begin
    print(f"copy of the library cache {result['copySeconds']:.2f} s", flush=True)
    for _ in range(2):
        measure("beside a private copy", rows, 4)
    measure("beside a copy without cas", rest, 4)
    drop()
    measure("dropped without cas", rest, 4)
    output.write_text(json.dumps(result, indent=1) + "\n")


if __name__ == "__main__":
    main()
