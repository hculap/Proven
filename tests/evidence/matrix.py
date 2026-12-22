"""Index the human ledger. This checks coverage and status, never awards credit."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
LEDGER = ROOT / "docs/REQUIREMENTS-MATRIX.md"
LOCATIONS = ROOT / "docs/implementation-paths.tsv"
STATUS = {"PENDING", "IMPLEMENTED_UNVERIFIED", "VERIFIED", "BLOCKED"}
DETAIL = {"G7 interface", "G7 profile", "G7 binding", "G7 trial"}
CODES = {"F": 15, "N": 7, "V": 11, "T": 14, "B": 18, "A": 6}
EXTRA = {"SDK": 6, "U": 4, "AG": 6, "AIV": 6, "AI": 10, "SI": 5, "LAT": 4, "PV": 7}


def ensure(ok, text):
    if not ok:
        raise ValueError(text)


def groups(counts):
    return {f"{key}{n:02}" for key, size in counts.items() for n in range(1, size + 1)}


NATIVE = groups(CODES) | {f"M{i}" for i in range(6)} | {f"G{i}" for i in range(1, 7)}
ALL = NATIVE | groups(EXTRA) | {"G7", "G8", "G9"} | DETAIL


def inputs():
    files = ("Proven-PRD.md", "Proven-Backlog.yaml", "docs/POC-SDK-SCOPE.md",
             "docs/POC-AGENT-SCOPE.md", "docs/POC-TRUST-SCOPE.md",
             "docs/POC-DEVELOPER-SCOPE.md", "tests/sdk/warm_latency.py",
             "docs/POC-ITERATION-SCOPE.md", "docs/POC-PREVIEW-SCOPE.md")
    found = {}
    for index in ("review-inputs", "addendum-inputs", "developer-inputs", "iteration-inputs",
                  "preview-inputs"):
        for line in (ROOT / f"docs/{index}.sha256").read_text().splitlines():
            pin, path = line.split("  ", 1)
            if path in files:
                ensure(path not in found and hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == pin,
                       "different input " + path)
                found[path] = pin
    ensure(set(found) == set(files), "missing specification pin")
    ids = re.findall(r"^- id: (\w+)$", (ROOT / files[1]).read_text(), re.M)
    ensure(len(ids) == len(set(ids)) and set(ids) == NATIVE | groups({"O": 10}), "backlog coverage")
    return found


def references(head):
    result = set()
    for prefix, start, tail, stop in re.findall(
        r"(?<![\w])([A-Z]+)(\d+)(?:[–-]([A-Z]*)(\d+))?", head
    ):
        if tail and tail != prefix:
            continue
        lo, hi = int(start), int(stop or start)
        ensure(0 <= lo <= hi <= 99, "invalid reference " + head)
        result.update(prefix + str(n).zfill(len(start)) for n in range(lo, hi + 1))
    return result & ALL


def paths(text):
    result = collections.defaultdict(list)
    for line in text.splitlines()[1:]:
        topics, items = line.split("\t")
        names = topics.split()
        targets = items.split()
        ensure(names and targets and set(names) <= ALL, "unknown or empty source group " + topics)
        for dest in targets:
            path = ROOT / dest
            ensure(not Path(dest).is_absolute() and path.resolve() == path and path.exists(),
                   "missing or indirect implementation " + dest)
        for key in names:
            result[key].extend(v for v in targets if v not in result[key])
    for key in DETAIL:
        result[key] = result["G7"]
    ensure(set(result) == ALL, "missing source references " + str(sorted(ALL - result.keys())))
    return result


def index(text, locations):
    rows, history = {}, {}
    recording, criteria = False, False
    for pos, line in enumerate(text.splitlines(), 1):
        if line == "## Live execution record":
            recording = True
        if line == "## P0 product and operating requirements":
            recording, criteria = False, True
        if not line.startswith("| ") or not line.endswith(" |"):
            continue
        fields = line[2:-2].split(" | ")
        label = fields[0]
        if recording:
            ensure(len(fields) == 5 and all(fields), f"incomplete observation at line {pos}")
            if label not in ("IDs", "---"):
                history[pos] = fields
        if not criteria or fields[-1] not in STATUS:
            continue
        key = label.split(", ")[0]
        ensure(len(fields) in (4, 8) and all(fields) and key in ALL and key not in rows,
               f"ambiguous criterion at line {pos}")
        rows[key] = dict(line=pos, label=label, status=fields[-1], criteria=fields[1:-1],
                         paths=locations[key], observations=[])
    ensure(set(rows) == ALL and history, "missing criteria " + str(sorted(ALL - rows.keys())))
    for pos, fields in history.items():
        for key in references(fields[0]):
            rows[key]["observations"].append(pos)
        for key in DETAIL:
            if key in fields[0]:
                rows[key]["observations"].append(pos)
    for key, row in rows.items():
        ensure(row["status"] != "VERIFIED" or row["observations"], "no observation for " + key)
    return rows, history


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--id", action="append", choices=sorted(ALL))
    parser.add_argument("--profile", choices=["native", "expanded"], default="expanded")
    parser.add_argument("--require-closed", action="store_true", help="Fail on every unresolved row in the profile.")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    hashes = inputs()
    rows, events = index(LEDGER.read_text(), paths(LOCATIONS.read_text()))
    roster = NATIVE if args.profile == "native" else ALL
    selection = set(args.id) if args.id else roster
    ensure(selection <= roster, "criterion outside selected profile")
    summary = collections.Counter(rows[k]["status"] for k in roster)
    active = {k: v for k, v in rows.items() if k in selection}
    observed = sorted({n for v in active.values() for n in v["observations"]})
    if args.json:
        print(json.dumps(dict(profile=args.profile, profileCounts=summary, inputs=hashes, rows=active,
                              history={n: events[n] for n in observed}), indent=2, ensure_ascii=False))
    else:
        print("Profile counts", args.profile, dict(sorted(summary.items())))
        if args.id:
            for key, item in active.items():
                print(key, item["status"], "matrix line", item["line"])
                print(*item["criteria"], sep="\n")
                print("Sources", *item["paths"])
            for n in observed:
                print(n, *events[n], sep=" | ")
    if args.require_closed and summary["VERIFIED"] != len(roster):
        raise SystemExit("Open rows " + " ".join(sorted(k for k in roster if rows[k]["status"] != "VERIFIED")))


if __name__ == "__main__":
    main()
