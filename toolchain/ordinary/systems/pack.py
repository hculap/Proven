"""Pack the instructions and the trial for an agent on macOS or Windows.

pack.py TRUST_KIT.tar OUT_DIR writes proven-rN-macos-test.zip and
proven-rN-windows-test.zip. The same inputs give the same bytes.
"""

import hashlib
import re
import sys
import zipfile
from pathlib import Path

here = Path(__file__).resolve().parent
repo = here.parents[2]
kit, target = Path(sys.argv[1]), Path(sys.argv[2])
name = kit.name.removesuffix(".tar")
release = re.fullmatch(r"proven-trust-(r\d+)", name)[1]
pin = hashlib.sha256(kit.read_bytes()).hexdigest()

shared = {
    "linux/kit.txt": f"{name} {pin}\n".encode(),
    f"linux/{kit.name}": kit.read_bytes(),
}
for path in ("setup.sh", "run.sh", "report.py", "NOTES.template.md"):
    shared[f"linux/{path}"] = (here / path).read_bytes()
for path in ("toolchain/ordinary/own_api.py", "docs/sdk/USER-GUIDE.md", "LICENSE"):
    shared[f"linux/{path}"] = (repo / path).read_bytes()

target.mkdir(parents=True, exist_ok=True)
for system, extra in {"macos": ["Dockerfile"], "windows": []}.items():
    files = {"AGENT.md": (here / f"AGENT-{system}.md").read_bytes(), **shared}
    files |= {f"linux/{path}": (here / path).read_bytes() for path in extra}
    folder = f"proven-{release}-{system}-test"
    with zipfile.ZipFile(target / f"{folder}.zip", "w", zipfile.ZIP_DEFLATED) as pack:
        for path, data in sorted(files.items()):
            assert path.endswith(".tar") or b"\r" not in data, path
            entry = zipfile.ZipInfo(f"{folder}/{path}", (2026, 1, 1, 0, 0, 0))
            entry.external_attr = 0o100644 << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            pack.writestr(entry, data)
    print(
        target / f"{folder}.zip",
        hashlib.sha256((target / f"{folder}.zip").read_bytes()).hexdigest(),
    )
