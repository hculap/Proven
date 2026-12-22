"""Write REPORT.md from the records of run.sh and pack everything for return.

report.py KIT BASE. The archive holds no user name and no host name: the home
directory becomes /home/USER in every text file.
"""

import getpass
import json
import re
import sys
import zipfile
from pathlib import Path

kit, base = Path(sys.argv[1]), Path(sys.argv[2])
out, home, user = base / "out", str(Path.home()), getpass.getuser()
SAVES = {"constant", "guide", "repair", "restored", "panel-edit"}
LIMIT = 2_000_000


def clean(text):
    text = text.replace(home, "/home/USER")
    return re.sub(rf"\b{re.escape(user)}\b", "USER", text) if len(user) > 2 else text


def read(name):
    path = out / name
    return path.read_text(errors="replace") if path.exists() else ""


def stage(name):
    """The steps of one trial and the first of them that failed."""
    path = out / name / "result.json"
    if not path.exists():
        tail = "\n".join(read(f"{name}.txt").splitlines()[-15:])
        return None, [
            f"**{name}**: no result.",
            "",
            "```text",
            tail,
            "```",
            "",
        ] if tail else [f"**{name}**: not run.", ""]
    doc = json.loads(path.read_text())
    lines = [
        f"**{name}**: {'PASS' if not doc['failures'] else 'FAIL at ' + ', '.join(doc['failures'])}",
        "",
    ]
    lines += ["| Step | Result | Seconds |", "| --- | --- | --- |"]
    for row in doc["steps"]:
        time = row.get("answerSeconds") or row.get("seconds") or ""
        lines.append(f"| {row['step']} | {'ok' if row['ok'] else 'FAILED'} | {time} |")
    bad = [row for row in doc["steps"] if not row["ok"]]
    if bad:
        lines += [
            "",
            "First failure:",
            "",
            "```json",
            json.dumps(bad[0], indent=1)[:3000],
            "```",
        ]
    return doc, [*lines, ""]


preview, shown = stage("preview")
proof, proved = stage("proof")
rows = {row["step"]: row for doc in (preview, proof) if doc for row in doc["steps"]}
steps = [line.split("\t") for line in read("steps.tsv").splitlines()]
missing = read("missing.txt").strip()
saves = [
    row["answerSeconds"]
    for doc in (preview, proof)
    if doc
    for row in doc["steps"]
    if row["step"] in SAVES and row["ok"]
]


def seconds(name, key="seconds"):
    row = rows.get(name)
    return (
        f"{row[key]} s"
        if row and row["ok"] and row.get(key) is not None
        else "no result"
    )


lines = [
    "# Proven R10 on this system",
    "",
    "Filled in by run.sh. The agent adds its own part in NOTES.md.",
    "",
    "| Question | Answer |",
    "| --- | --- |",
    f"| Does the machine meet the requirements? | {'yes' if not missing else 'no: ' + missing.replace(chr(10), ', ')} |",
    f"| Did the SDK install? | {'yes' if (base.parent / '.local/proven/current/bin/proven').exists() else 'no'} |",
    f"| Preview of own endpoints | {'not run' if not preview else 'PASS' if not preview['failures'] else 'FAIL'} |",
    f"| Full proof and build of Hello | {'not run' if not proof else 'PASS' if not proof['failures'] else 'FAIL'} |",
    f"| First preview | {seconds('first-preview', 'answerSeconds')} |",
    f"| From a save to the answer | {f'{min(saves)} to {max(saves)} s' if saves else 'no result'} |",
    f"| From a save to a compile error | {seconds('mistake')} |",
    f"| Full proof behind the preview | {seconds('proof')} |",
    f"| proven build | {seconds('build')} |",
    f"| Answered to the host system | {'see NOTES.md' if read('serve.jsonl') else 'not run'} |",
    "",
    "## Machine",
    "",
    "```text",
    read("machine.txt").strip(),
    read("disk.txt").strip(),
    "```",
    "",
    "## Installation",
    "",
    *[f"- {label}: exit {code}, {int(ms) / 1000:.1f} s" for label, code, ms in steps],
    "",
    "## Trials",
    "",
    *shown,
    *proved,
]
(out / "REPORT.md").write_text(clean("\n".join(lines)))
notes = base / "NOTES.md"
if not notes.exists():
    notes.write_text((kit / "NOTES.template.md").read_text())
target = base / "proven-report.zip"
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as pack:
    pack.writestr("NOTES.md", clean(notes.read_text()))
    for path in sorted(out.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            data = (
                data
                if len(data) <= LIMIT
                else data[: LIMIT // 2] + b"\n[...]\n" + data[-LIMIT // 2 :]
            )
            pack.writestr(
                str(path.relative_to(out)), clean(data.decode(errors="replace"))
            )
print((out / "REPORT.md").read_text())
print("PACKED", target)
