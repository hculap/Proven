"""Hosted, non-issuing stage-5/6 controls. No production queue or checker store."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.release_controls"

from tests.decision import release_audit as audit
from tests.decision.loss import MARKER, PIN
from toolchain.adjudication import observations, sources, transport
from toolchain.adjudication import worker as acquisition
from toolchain.trials.channel import canonical, identity, require, write_once
from toolchain.trials.judge.records import direct, read, sha, tree

from . import ticket

HERE = Path(__file__).absolute().parent
WORK = sources.REPO / "out/build"
PKG = WORK / "observations"
RESULT = WORK / "result"
SEALED = WORK / "sealed"
DRIVER = WORK / "driver"
TRUE = Path("/usr/bin/true")
MARK = RESULT / ".proven-negative-loss"


def save(path, doc):
    write_once(path, canonical(doc))


def fresh():
    selection = ticket.current()
    WORK.mkdir(mode=0o700, parents=True)
    for name in (
        "observations",
        "observations/controls",
        "driver",
        "sealed",
        "result",
        "result/state",
        "result/out",
        "result/log",
        "test-programs",
    ):
        (WORK / name).mkdir(mode=0o700)
    write_once(MARK, MARKER)
    MARK.chmod(0o400)
    print("prepared test observer", identity(selection))


def host(selection):
    with direct(TRUE).open("rb") as stream:
        header = stream.read(20)
    require(
        header[:7] == b"\x7fELF\x02\x01\x01"
        and header[18:] == b"\x3e\0"
        and os.access(TRUE, os.X_OK),
        "missing x86-64 control image",
    )
    require((PKG / "true.header").read_bytes() == header, "changed substitute header")
    info = acquisition.pins(selection)
    require(
        info["checker"] == {"binding.json": PIN["binding"], "program": PIN["elf"]}
        and sha(TRUE) != PIN["elf"],
        "unrelated operator or checker",
    )
    return {
        **info,
        "substituteSha256": sha(TRUE),
        "headerSha256": sha(PKG / "true.header"),
    }


def copy(source, target, pin, mode=0o400):
    require(sha(source) == pin, "source identity mismatch")
    target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst, transport.BLOCK)
    target.chmod(mode)
    require(sha(target) == pin, "copy changed")


def acquire():
    selection = ticket.current()
    doc = selection["assignment"]
    require(
        doc["operator"]["mode"] == "build" and doc["audit"]["mode"] == "audit",
        "production state recovery forbidden",
    )
    (WORK / "checker").rename(DRIVER / "checker")
    copy(sources.LOCK, PKG / "acceptance.lock.json", doc["checkerLockSha256"])
    with direct(TRUE).open("rb") as fd:
        write_once(PKG / "true.header", fd.read(20))
    save(PKG / "host.json", host(selection))
    # These modes import the authenticated build and inventory only. A previous
    # native or public release receipt cannot be supplied to this controller.
    acquisition.recover(doc["operator"])
    acquisition.recover(doc["audit"])
    require(sha(DRIVER / "adjudicate") == ticket.PROGRAM, "unrelated operator")
    for path, text in doc["docket"]["files"].items():
        write_once(SEALED / path, text.encode())
    runs = SEALED / "runs"
    runs.mkdir(mode=0o700)
    records = {}
    for role, descriptor in doc["roles"].items():
        folder = runs / role
        row = transport.stage(descriptor, folder)
        ledger = tree(folder)
        require(
            identity(ledger) == doc["audit"]["inventories"][role] == row["filesSha256"],
            "different original source run",
        )
        records[role] = row
        save(PKG / "inventories" / (role + ".json"), ledger)
        request = row["receipt"]["challenge"]["request"]
        for name, suffix in (
            ("invocation.json", ".capture"),
            ("receipt.json", ".receipt"),
        ):
            key = f"acceptance/{request}/{name}"
            copy(folder / key, PKG / "strict" / (role + suffix), ledger[key])
    save(PKG / "sources.json", records)
    transport.assert_runs(doc["roles"], records, runs)
    audit.subject_files(PKG, doc)


def plan(selection, facts, phase):
    """Only the physical checker differs, never the trusted release inputs."""
    doc = selection["assignment"]
    driver = WORK / "test-programs" / phase
    driver.mkdir(mode=0o700)
    copy(DRIVER / "adjudicate", driver / "adjudicate", ticket.PROGRAM, 0o500)
    copy(
        DRIVER / "checker/binding.json", driver / "checker/binding.json", PIN["binding"]
    )
    if phase == "swapped":
        copy(TRUE, driver / "checker/program", facts["substituteSha256"], 0o500)
    elif phase != "missing":
        copy(DRIVER / "checker/program", driver / "checker/program", PIN["elf"], 0o500)
    programs = {"/operator/" + name: value for name, value in tree(driver).items()}
    programs.setdefault("/operator/checker/program", None)
    programs.update(
        {
            "/usr/bin/python3.12": facts["pythonSha256"],
            "/invoke.py": sha(sources.REPO / "toolchain/adjudication/invoke.py"),
            "/loss.py": sha(sources.REPO / "tests/decision/loss.py"),
            "/observe.py": sha(HERE / "observe.py"),
        }
    )
    request = {
        "format": "proven.release.controls.request.v1",
        "purpose": ticket.ONLY,
        "exercise": phase,
        "id": identity([identity(selection), facts["run"], phase]),
        "permissionSha256": identity(doc["permission"]),
        "mode": doc["mode"],
        "stage": doc["mode"] + "Release",
        "docketSha256": doc["docket"]["sha256"],
        "roles": doc["roles"],
        "programs": programs,
    }
    require(
        request == audit.request_shape(selection, facts, phase),
        "unexpected test program or request",
    )
    save(driver / "request.json", request)
    return driver, request


def snapshot(driver):
    require(MARK.read_bytes() == MARKER, "observer marker changed")
    return {
        "driver": tree(driver),
        "reservations": tree(RESULT / "state"),
        "inputsSha256": identity(tree(SEALED)),
    }


def compact(record, doc, carried):
    """Keep process and role bytes. The disposable FULL views must stay private."""
    run = doc["roles"]["base"]["runId"]
    directory = RESULT / "out"
    require({p.name for p in directory.iterdir()} <= {run}, "foreign output")
    root = directory / run
    output = tree(root) if root.exists() else {}
    save(record / "output.json", output)
    delta = observations.delta(output, carried, False)
    for key, pin in delta.items():
        if key in (
            "release/checker/receipt.json",
            "release/lineage.json",
        ) or re.fullmatch(r"release/roles/[1-9][0-9]*[.]json", key):
            copy(root / key, record / "fragments" / key, pin)
    if "report.json" in output:
        fields = audit.result_view(root, output)
        save(record / "views.json", fields)
        audit.decision_fields(fields, doc, output)
    # This one fresh scratch root can contain another complete copy of the
    # four large source trees. Never move it into the retained observations.
    if root.exists():
        require(
            root.parent == RESULT / "out"
            and sources.RUN.fullmatch(run)
            and direct(root, True) == root,
            "unexpected scratch output",
        )
        shutil.rmtree(root)


def exercise(selection, facts, phase, carried, previous):
    doc = selection["assignment"]
    case = PKG / "controls" / phase
    case.mkdir(mode=0o700)
    driver, request = plan(selection, facts, phase)
    save(case / "request.json", request)
    before = snapshot(driver)
    require(
        not any((RESULT / "out").iterdir())
        and not any((RESULT / "log").iterdir())
        and previous == before["reservations"],
        "expected empty output and continuous test history",
    )
    save(case / "before.json", before)
    try:
        with (case / "mount.log").open("xb") as log:
            status = subprocess.run(
                ["/bin/bash", "-p", HERE / "guest.sh", identity(request), phase],
                check=False,
                cwd=WORK,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
            ).returncode
        save(case / "wrapper.json", status)
    finally:
        (RESULT / "log").rename(case / "log")
        (RESULT / "log").mkdir(mode=0o700)
        after = snapshot(driver)
        save(case / "after.json", after)
    require(
        before["driver"] == after["driver"]
        and before["inputsSha256"] == after["inputsSha256"]
        and previous.items() <= after["reservations"].items(),
        "isolated exercise drift",
    )
    compact(case, doc, carried)
    require(status == 0, "wrapper failed or did not observe the selected checker")
    return after["reservations"]


def evaluate():
    selection = ticket.current()
    doc = selection["assignment"]
    require(
        "GH_TOKEN" not in os.environ
        and "GITHUB_TOKEN" not in os.environ
        and not any((RESULT / "state").iterdir()),
        "token or pre-existing checker history",
    )
    facts = host(selection)
    require(
        facts == read(PKG / "host.json")
        and sha(DRIVER / "adjudicate") == ticket.PROGRAM,
        "changed host, operator or checker",
    )
    previous, carried = audit.subject_files(PKG, doc)
    audit.expected_claim(doc, previous)
    size = sum(p.stat().st_size for p in SEALED.rglob("*") if p.is_file())
    require(
        shutil.disk_usage(WORK).free > size + 512 * transport.BLOCK,
        "cannot stage private positive",
    )
    history = {}
    try:
        for phase in ticket.EXERCISES:
            history = exercise(selection, facts, phase, carried, history)
    finally:
        (RESULT / "state").rename(PKG / "reservations")
    require(
        ticket.current() == selection and host(selection) == facts,
        "changed guest controller",
    )
    result = audit.summary(PKG, selection, facts["run"])
    save(PKG / "observation.json", result)
    print(
        "supplementary controls",
        doc["mode"],
        identity(result),
        "release eligible false",
    )


def seal():
    """Distinct tar root, filename and artifact. No published report, grant or actor."""
    direct(PKG, True)
    with (
        (WORK / "members").open("xb") as names,
        (WORK / "checksums.txt").open("xb") as manifest,
    ):
        for key, pin in tree(PKG).items():
            require(
                audit.archive_member(key) and not os.access(PKG / key, os.X_OK),
                "executable or private release material",
            )
            manifest.write(f"{pin}  observations/{key}\n".encode())
            names.write(f"observations/{key}\0".encode())
        names.write(b"checksums.txt\0")
    subprocess.run(
        [
            "/usr/bin/tar",
            "--zstd",
            "-cf",
            "release-controls.tar.zst",
            "--no-recursion",
            "--null",
            "-T",
            "members",
        ],
        cwd=WORK,
        check=True,
        env={"PATH": "/usr/bin:/bin"},
    )
    print("observer archive", sha(WORK / "release-controls.tar.zst"))


if __name__ == "__main__":
    os.umask(0o077)
    [verb] = sys.argv[1:]
    sys.exit(
        {"fresh": fresh, "acquire": acquire, "evaluate": evaluate, "seal": seal}[verb]()
    )
