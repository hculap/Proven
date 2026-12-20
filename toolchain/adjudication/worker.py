"""Hosted controller. The acquisition phase never starts a downloaded program."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials.channel import canonical, identity, require, write_once
from toolchain.trials.judge.records import direct, read, sha, tree

from . import observations as obs
from . import queue, transport
from . import sources as s

WORK = s.REPO / "out/build"
PKG = WORK / "package"
RESULT = WORK / "result"
DRIVER = WORK / "driver"
SEALED = WORK / "sealed"


def save(name, value):
    write_once(PKG / name, canonical(value))


def fresh():
    ticket = queue.current()
    WORK.mkdir(mode=0o700, parents=True)
    for name in (
        "package",
        "home",
        "evidence",
        "driver",
        "sealed",
        "result",
        "result/log",
        "result/state",
        "result/out",
    ):
        (WORK / name).mkdir(mode=0o700)
    print("mode=" + ticket["assignment"]["mode"])


def restore_state(src, dest, expected):
    files = tree(src) if src.exists() else {}
    require(
        identity(files) == expected and not any(dest.iterdir()),
        "wrong previous checker history",
    )
    for key, pin in files.items():
        path = dest / key
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(src / key, path)
        path.chmod(0o400)
        require(sha(path) == pin, "changed run state")
    if files:
        for folder in ("ids", "requests"):
            (dest / folder).mkdir(mode=0o700, exist_ok=True)
        for folder in (dest / "requests").iterdir():
            direct(folder, True)
            (folder / "work").mkdir(mode=0o700)
    return files


def recover(receipt):
    """The earlier raw ZIP and .tar.zst pins apply even to a previous refusal."""
    with transport.temporary(WORK) as tmp:
        origin = receipt["origin"]
        info = transport.package(origin, tmp)
        require(all(origin[k] == v for k, v in info.items()), "changed hosted record")
        pkg = tmp / "package"
        summary = read(pkg / "result.json")
        require(
            summary
            == {k: v for k, v in receipt.items() if k not in ("format", "origin")},
            "prior metadata not authenticated by its raw archive",
        )
        if receipt["mode"] == "build":
            pin = obs.operator(pkg)
            require(pin == receipt["operatorSha256"], "wrong operator")
            program = DRIVER / "adjudicate"
            shutil.copyfile(pkg / "adjudicate", program)
            program.chmod(0o500)
            require(sha(program) == pin, "operator transfer failed")
        elif receipt["mode"] in s.RELEASE:
            save(
                "prior.json",
                restore_state(pkg / "state", RESULT / "state", receipt["stateSha256"]),
            )
        elif receipt["mode"] == "audit":
            require(
                summary["status"] == "PASS"
                and all(
                    sha(pkg / "inventories" / (k + ".json")) == v
                    for k, v in receipt["inventories"].items()
                ),
                "wrong evaluation package",
            )


def pins(ticket):
    keys = tree(DRIVER / "checker")
    require(
        keys == {"binding.json": s.BINDING, "program": read(s.LOCK)["programSha256"]},
        "checker differs from the controlled build",
    )
    return {
        "control": ticket["control"],
        "ticketSha256": identity(ticket),
        "run": s.positive(int(os.environ["GITHUB_RUN_ID"])),
        "attempt": 1,
        "pythonSha256": sha(Path("/usr/bin/python3.12")),
        "checker": keys,
        "arch": os.uname().machine,
        "os": os.environ["ImageOS"],
        "image": os.environ["ImageVersion"],
    }


def acquire():
    ticket = queue.current()
    doc = ticket["assignment"]
    shutil.copyfile(s.LOCK, PKG / "acceptance.lock.json")
    (WORK / "checker").rename(DRIVER / "checker")
    host = pins(ticket)
    save("host.json", host)
    if doc["mode"] == "build":
        return
    recover(doc["operator"])
    if doc["mode"] in s.RELEASE:
        recover(doc["audit"])
        if doc["prior"]:
            recover(doc["prior"])
        else:
            save("prior.json", {})
        for name, text in doc["docket"]["files"].items():
            write_once(SEALED / name, text.encode())
    runs = SEALED / "runs"
    runs.mkdir(mode=0o700)
    records = {}
    for role, row in doc["roles"].items():
        records[role] = transport.stage(row, runs / role)
        save(f"inventories/{role}.json", tree(runs / role))
        save(f"input/{role}.json", records[role])
    save("sources.json", records)
    write_once(
        DRIVER / "request.json", canonical(obs.launch(doc, host["pythonSha256"]))
    )
    shutil.copyfile(DRIVER / "request.json", PKG / "request.json")


def unchanged(doc):
    records = read(PKG / "sources.json")
    transport.assert_runs(doc["roles"], records, SEALED / "runs")
    require(
        sha(DRIVER / "adjudicate") == doc["operator"]["operatorSha256"]
        and sha(DRIVER / "request.json") == sha(PKG / "request.json"),
        "driver changed",
    )
    for k, item in records.items():
        require(
            item["filesSha256"] == sha(PKG / "inventories" / (k + ".json")),
            "staged ledger differs from original",
        )
    if doc["mode"] in s.RELEASE:
        require(
            {k: v["filesSha256"] for k, v in records.items()}
            == doc["audit"]["inventories"]
            and all(
                (SEALED / k).read_bytes() == v.encode()
                for k, v in doc["docket"]["files"].items()
            ),
            "different run or dossier",
        )


def guest(doc):
    unchanged(doc)
    request = sha(DRIVER / "request.json")
    if doc["mode"] in s.RELEASE:
        require(
            read(PKG / "prior.json") == tree(RESULT / "state"),
            "unexpected initial checker history",
        )
        size = sum(p.stat().st_size for p in SEALED.rglob("*") if p.is_file())
        require(
            shutil.disk_usage(WORK).free > size + 512 * transport.BLOCK,
            "insufficient space to stage output",
        )
    with (PKG / "guest.log").open("xb") as file:
        code = subprocess.run(
            ["/bin/bash", "-p", obs.HERE / "guest.sh", request],
            check=False,
            cwd=WORK,
            stdin=subprocess.DEVNULL,
            stdout=file,
            stderr=subprocess.STDOUT,
        ).returncode
    save("exit.json", code)
    require(code in (0, 3), "isolated worker error")
    unchanged(doc)
    root = RESULT / "out"
    if doc["mode"] in s.RELEASE:
        run = doc["roles"]["base"]["runId"]
        require({p.name for p in root.iterdir()} <= {run}, "foreign output")
        dest = root / run
        output = tree(dest) if dest.exists() else {}
        save("output.json", output)
        files = {k: read(PKG / "inventories" / (k + ".json")) for k in s.ROLES}
        carried = obs.layout(files, doc["docket"]["files"])
        extra = obs.delta(output, carried, code == 0)
        (PKG / "new").mkdir()
        for key in extra:
            path = PKG / "new" / key
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(dest / key, path)
    else:
        require(not any(root.iterdir()), "audit published bytes")


def evaluate():
    ticket = queue.current()
    doc = ticket["assignment"]
    require(
        "GH_TOKEN" not in os.environ and pins(ticket) == read(PKG / "host.json"),
        "unexpected credential or runtime drift",
    )
    if doc["mode"] == "build":
        shutil.copyfile(WORK / "evidence/fetch-rust.log", PKG / "fetch-rust.log")
        with (PKG / "build.log").open("xb") as file:
            subprocess.run(
                [
                    s.REPO / "toolchain/guest.sh",
                    "/bin/bash",
                    "-p",
                    obs.HERE / "build.sh",
                ],
                check=True,
                cwd=WORK,
                stdin=subprocess.DEVNULL,
                stdout=file,
                stderr=subprocess.STDOUT,
            )
    else:
        try:
            guest(doc)
        finally:
            # Even a failed invocation must leave its trace and all consumed IDs.
            for name in ("log", "state"):
                (RESULT / name).rename(PKG / name)
    require(
        queue.current() == ticket and pins(ticket) == read(PKG / "host.json"),
        "late host drift",
    )
    summary = obs.summary(PKG, ticket, int(os.environ["GITHUB_RUN_ID"]))
    save("result.json", summary)
    print(summary["status"], summary["mode"], identity(summary))
    return 0 if summary["status"] == "PASS" else 3


def seal():
    # Keep only operator-owned outputs. The run trees and client records never enter the package.
    direct(PKG, True)
    with (
        (WORK / "members").open("xb") as names,
        (WORK / "checksums.txt").open("xb") as manifest,
    ):
        for key, pin in tree(PKG).items():
            require(key.isprintable() and "\\" not in key, "unsafe package key")
            manifest.write(f"{pin}  package/{key}\n".encode())
            names.write(f"package/{key}\0".encode())
        names.write(b"checksums.txt\0")
    subprocess.run(
        [
            "/usr/bin/tar",
            "--zstd",
            "-cf",
            "package.tar.zst",
            "--no-recursion",
            "--null",
            "-T",
            "members",
        ],
        cwd=WORK,
        check=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    print("package", sha(WORK / "package.tar.zst"))


if __name__ == "__main__":
    os.umask(0o077)
    [verb] = sys.argv[1:]
    sys.exit(
        {"fresh": fresh, "acquire": acquire, "evaluate": evaluate, "seal": seal}[verb]()
    )
