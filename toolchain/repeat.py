"""Measure the independent reference bootstrap in a clean guest."""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from toolchain.invoke import run

stage = sys.argv[1]
folder = Path.cwd() / "evidence"
result = run(Path.cwd(), folder, stage, [HERE / "reference.sh", stage], seconds=19_200)
if result.code:
    path = Path("upstream/rattle/build/stage1/bootstrap.work")
    if path.is_dir():
        logs = sorted(path.glob("*.log"), key=lambda p: p.stat().st_mtime)
        with (folder / "latest.log").open("xb") as file:
            for log in logs[-6:]:
                with log.open("rb") as stream:
                    stream.seek(max(0, log.stat().st_size - 8192))
                    file.write(log.name.encode() + b"\n" + stream.read())
    raise SystemExit(result.code)
print((folder / (stage + ".log")).read_text(errors="replace")[-1800:])
