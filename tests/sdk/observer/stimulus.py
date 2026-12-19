"""Known short-lived processes for a disposable observer preflight."""

import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/tools")
from decode import catalog, need, sha


def run():
    image = "/tools/launch"
    images = {image: "native", "/usr/bin/python3.12": "python", "/tools/renamed": "native"}
    # The deliberately opaque alias must be recognized via the input digest.
    known = catalog(Path("/"), images)
    need("TracerPid:\t0\n" in Path("/proc/self/status").read_text(), "unexpected tracer")
    session = {"binarySha256": sha(Path(image)), "steps": []}
    for name in ("short", "burst", "nested", "script", "replace"):
        argv = [image, name]
        start = time.monotonic_ns()
        with subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin", "HOME": "/tmp"}
        ) as proc:
            code = proc.wait(timeout=10)
        need(code == 0, f"failed synthetic launch {name}")
        session["steps"].append(
            {
                "name": name,
                "pid": proc.pid,
                "argv": argv,
                "startNs": start,
                "finishNs": time.monotonic_ns(),
                "status": code,
            }
        )
    need(known == catalog(Path("/"), images), "changed preflight files")
    Path("/result/images.json").write_text(json.dumps(known) + "\n")
    Path("/result/session.json").write_text(json.dumps(session) + "\n")


if __name__ == "__main__":
    run()
