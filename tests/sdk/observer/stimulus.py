"""Known short-lived processes for a disposable observer preflight."""

import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, "/operator")
from probes import host, require, sha


def run():
    image = "/tools/launch"
    session = {"binarySha256": sha(Path(image)), "steps": [], "host": host()}
    for name in ("short", "burst", "nested", "script", "replace"):
        argv = [image, name]
        start = time.monotonic_ns()
        with subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, env={"PATH": "/usr/bin", "HOME": "/tmp"}
        ) as proc:
            code = proc.wait(timeout=10)
        require(code == 0, f"failed synthetic launch {name}")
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
    Path("/result/session.json").write_text(json.dumps(session) + "\n")


if __name__ == "__main__":
    run()
