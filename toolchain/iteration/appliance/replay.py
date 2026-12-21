"""Verify the additional, unsigned engineering profile before timing replay."""

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

HERE = Path(__file__).absolute().parent


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(value):
    if not value:
        raise ValueError("unbound or incomplete immutable SDK setup")


def encode(value):
    return json.dumps(
        value, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    ).encode()


def first(path):
    with path.open("rb") as stream:
        line = stream.readline(32768)
    record = json.loads(line)
    require(line == encode(record) + b"\n")
    return record


def capacity(inventory, budget):
    """Reconstruct the required reservations independently on the x86-64 guest."""
    mib = 1 << 20
    page = 4096
    sizes = ("members", "files", "links", "directories", "fileBytes", "pageBytes")
    numbers = (
        "sizeBytes",
        "inodes",
        "reserveBytes",
        "availableBytes",
        "swapFreeBytes",
        "workFreeBytes",
        "resultFreeBytes",
    )
    require(
        set(budget) == {*numbers, "fits", "sharedDisk"}
        and type(budget["sharedDisk"]) is bool
        and all(type(budget[k]) is int and budget[k] >= 0 for k in numbers)
        and all(type(inventory[k]) is int and inventory[k] >= 0 for k in sizes)
        and inventory["members"]
        == sum(inventory[k] for k in ("files", "links", "directories"))
        and inventory["files"] > 0
    )
    before = inventory["fileBytes"] + inventory["links"] * page
    need = inventory["pageBytes"]
    require(
        need % page == 0
        and before <= need <= before + inventory["files"] * (page - 1)
        and budget["sizeBytes"] == need + 64 * mib
        and budget["inodes"] == inventory["members"] + 4096
        and budget["reserveBytes"] == 4096 * mib + page * budget["inodes"]
        and budget["availableBytes"] >= budget["reserveBytes"]
        and budget["availableBytes"] + budget["swapFreeBytes"]
        >= budget["sizeBytes"] + budget["reserveBytes"]
        and budget["workFreeBytes"] >= (3584 if budget["sharedDisk"] else 3072) * mib
        and budget["resultFreeBytes"] >= 512 * mib
        and budget["fits"] is True
    )


def check(record, size, suite, plan, inventory, process, start, helpers):
    """The setup brackets precede the cold command and all edit windows."""
    require(
        suite in ("endpoint", "domain")
        and record["suite"] == suite
        and record["format"] == "proven.iteration.appliance.v1"
        and record["releaseCredit"] is False
        and record["planSha256"] == plan
        and record["observer"] == ["/operator/tools/run.py", suite, plan]
        and re.fullmatch(r"mnt:\[[1-9]\d*\]", record["namespace"])
        and record["applianceFiles"] == helpers
        and set(size) == {"startedNs", "inventory", "budget"}
        and all(encode(record[k]) == encode(v) for k, v in size.items())
        and all(
            type(stamp) is int and stamp > 0
            for stamp in (
                process["startNs"],
                record["startedNs"],
                record["copyStartedNs"],
                record["sealedNs"],
                record["finishedNs"],
                start,
                process["endNs"],
            )
        )
        and process["startNs"]
        <= record["startedNs"]
        < record["copyStartedNs"]
        < record["sealedNs"]
        < record["finishedNs"]
        <= start
        < process["endNs"]
        and record["budget"]["fits"] is True
        and all(
            encode(record["inventory"][k]) == encode(v) for k, v in inventory.items()
        )
    )
    capacity(record["inventory"], record["budget"])
    flags = record["mount"].split()
    require(
        len(flags) == 11
        and flags[0].isdecimal()
        and int(flags[0]) > 0
        and flags[3:5] == ["/", "/sdk"]
        and flags[6:10] == ["unbindable", "-", "tmpfs", "tmpfs"]
        and {"nosuid", "nodev"} <= set(flags[5].split(","))
        and "noexec" not in flags[5].split(",")
        and all(
            value.startswith("ro,") and "rw" not in value.split(",")
            for value in (flags[5], flags[10])
        )
    )
    who = record["process"]
    caps = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    require(
        all(type(who[k]) is int and who[k] > 0 for k in ("uid", "gid"))
        and who["NoNewPrivs"] == "1"
        and who["TracerPid"] == "0"
        and all(who[k] == "0000000000000000" for k in caps)
    )


def inspect(evidence, suite, plan, manifest, entries, setpriv):
    """Operator supplies the locked inventory after authenticating the distribution."""
    guest = evidence / "guest"
    process = json.loads((guest / "process.json").read_bytes())
    require(
        all(
            process[name + "Sha256"] == sha(guest / name)
            for name in ("stdout", "stderr")
        )
    )
    record, size = first(guest / "stdout"), first(guest / "stderr")
    session = json.loads((evidence / "result/session.json").read_bytes())
    request = json.loads((evidence / "controls/plan.json").read_bytes())
    require(
        request["residentWatcher"] is True
        and session["planSha256"] == plan
        and sha(evidence / "controls/plan.json") == plan
    )
    files = ("enter.py", "guard.py", "inventory.py")
    helpers = {k: sha(HERE / k) for k in files}
    counts = Counter(item["kind"] for item in entries.values())
    inventory = {
        "inventorySha256": hashlib.sha256(encode(entries)).hexdigest(),
        "members": len(entries),
        "files": counts["file"],
        "links": counts["link"],
        "directories": counts["directory"],
        "cliSha256": manifest["cliSha256"],
        "sdkLockSha256": manifest["sdkLockSha256"],
        "revision": manifest["source"]["revision"],
    }
    check(
        record,
        size,
        suite,
        plan,
        inventory,
        process,
        session["startedNs"],
        {**helpers, "setpriv": setpriv},
    )
    return record
