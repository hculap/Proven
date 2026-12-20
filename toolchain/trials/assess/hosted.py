"""Hosted-only sealed native assessment. The network phase never starts an application."""

import argparse
import os
import shutil
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]

from common import capture, hosted

from toolchain.trials import exercise, release_import, worker
from toolchain.trials.assess import binding, custody, ticket
from toolchain.trials.channel import canonical, identity, require, write_once
from toolchain.trials.files import visible
from toolchain.trials.judge.records import direct, read, sha, token, tree
from toolchain.trials.judge.run import modules
from toolchain.trials.limits import instruction
from toolchain.trials.worker import BASE, CONTROLS, EVIDENCE, STATE

OPERATOR = EVIDENCE / "operator"
TRUSTED = BASE / "trusted"
REFERENCE = BASE / "reference"
BUILD = REPO / "out/build"
PYTHON = Path("/usr/bin/python3.12")
ADJUDICATE = "/trusted/adjudicate"
PINS = (
    ".bazelrc",
    ".bazelversion",
    "MODULE.bazel",
    "MODULE.bazel.lock",
    "toolchain/compiler.lock.json",
    "toolchain/library.lock.json",
    "toolchain/cycle/acceptance.lock.json",
    "toolchain/stdlib.json",
    "toolchain/edges.json",
    "toolchain/actions.py",
    "toolchain/install-checks/common.py",
    "toolchain/install-checks/ledger.py",
    "toolchain/install-checks/proofs.py",
    "toolchain/trials/general/observe.py",
    "toolchain/trials/general/observation.py",
    "toolchain/trials/general/replay.py",
)


def copy(src, dest):
    write_once(dest, direct(src).read_bytes())
    require(sha(src) == sha(dest), "copy mismatch")


def stage_tools(doc, output):
    for path in PINS:
        copy(REPO / path, output / path)
    for folder, label in [
        ("toolchain/trials/judge", "driverSha256"),
        ("tests/trials/oracles", "evaluatorSha256"),
    ]:
        for path in (REPO / folder).glob("*.py"):
            if not path.name.startswith("test_"):
                copy(path, output / folder / path.name)
        require(
            modules(output / folder, True) == doc["judge"][label],
            "observer code changed",
        )


def control(cfg):
    # Keep participant-visible inputs and the external grant in disjoint mounts.
    for folder in (
        STATE,
        STATE / "guest",
        STATE / "guest/home",
        STATE / "guest/cache",
        STATE / "operator",
        STATE / "operator/versions",
        STATE / "operator/issued",
        STATE / "tmp",
        CONTROLS,
        BASE / "readonly",
    ):
        folder.mkdir(mode=0o700)
    (STATE / "tmp").chmod(0o1777)
    for name in worker.GUEST:
        copy(HERE.parent / name, BASE / "readonly/toolchain/trials" / name)
    for area in ("scope", "review"):
        source = OPERATOR / "post" / area
        shutil.copytree(source, CONTROLS / area)
        require(
            tree(source) == tree(CONTROLS / area)
            and sha(CONTROLS / area / (area + ".json")) == cfg[area + "Sha256"],
            "substituted operator documents",
        )
    write_once(CONTROLS / "config.json", canonical(cfg))


def fetch(doc, role, row):
    subject = row["trial"]
    host = hosted()
    worker.save("host.json", host)
    folder, measured = ticket.stage(OPERATOR, doc, subject)
    copy(measured, EVIDENCE / "config.json")
    cfg = binding.assignment(doc, subject, role, read(measured))
    worker.save("assignment.json", cfg)
    require(
        tree(folder) == row["files"] and cfg["sdk"]["signed"] is True,
        "changed project or unsigned SDK",
    )
    if role == "replay":
        first = custody.acquire(
            int(os.environ["GITHUB_RUN_ID"]),
            host["controller"],
            doc,
            subject,
            "primary",
            REFERENCE,
        )
        worker.save("reference.json", first)
        require(
            first["worker"]["conclusion"] == "success",
            "replay lacks completed reference",
        )
    release_import.fetch(cfg, BASE, EVIDENCE)


class FixedCommands:
    def __init__(self, cfg, sdk, row):
        self.config = cfg
        self.sdk = sdk
        self.row = row
        app = OPERATOR / "post/project"
        self.files = visible(
            {p: direct(app / p).read_bytes().decode("utf8") for p in tree(app)},
            cfg["arm"],
        )
        require(identity(self.files) == cfg["exerciseInputs"], "altered submission")
        self.commands = []
        self.proof = None
        self.grant = None

    def exchange(self, packet):
        i = len(self.commands) + 1
        require(
            i <= len(binding.COMMANDS)
            and packet["request"] == {"argv": binding.expected_command(i, self.proof)},
            "unexpected SDK command or run",
        )
        name = instruction(packet, self.files, self.config)
        print("Isolated SDK call", i, name, flush=True)
        result = worker.dispatch(self.config, self.sdk, i, packet, self.files)
        print("Returned", result["layer"], result["answer"]["code"], flush=True)
        if i == 3:
            self.proof = result.get("runId")
        digest = binding.command(BASE, self.row, self.config, i, self.proof)
        grant = sha(binding.authority(BASE, self.row) / "authority.json")
        if self.grant is None:
            self.grant = grant
        require(self.grant == grant, "different issued authority")
        self.commands.append(digest)
        return result


def guest(stage, sdk, app, previous, command):
    target = EVIDENCE / ("output" if stage == "judge" else stage + "-output")
    target.mkdir(mode=0o700)
    limit = ["timeout", "--signal=TERM", "--kill-after=20", "1800"]
    argv = [
        HERE / "terminal.sh",
        sdk,
        OPERATOR,
        direct(app, True),
        previous or "-",
        target,
        TRUSTED,
        token(app.name),
        *command,
    ]
    event = capture(EVIDENCE, stage, [*limit, *argv], allow=range(256), markers=True)
    require(
        event["exit"] == binding.trace(EVIDENCE, stage) == 0,
        f"isolated {stage} exited {event['exit']}, see retained logs",
    )


def inspect_publication(doc, cfg, row, client, pins, live):
    issued = binding.authority(BASE, row)
    for name in ("authority.json", "authority.sha256", "bundle/operator/issuance.json"):
        copy(issued / name, OPERATOR / "grant" / name)
    require(
        tree(issued / "bundle")
        == read(issued / "authority.json", client.grant)["bundleFiles"],
        "issued bundle differs from manifest",
    )
    copy(EVIDENCE / "installed-manifest.json", OPERATOR / "manifest.json")
    stage_tools(doc, TRUSTED)
    executable = TRUSTED / "adjudicate"
    copy(BUILD / "adjudicate", executable)
    executable.chmod(0o500)
    require(
        (BUILD / "evidence/adjudicate.sha256").read_text()
        == sha(executable) + "  adjudicate\n",
        "different compiled external inspector",
    )
    worker.save(
        "tools.json",
        {
            "trusted": tree(TRUSTED),
            "pythonSha256": sha(PYTHON),
            "terminalSha256": sha(HERE / "terminal.sh"),
            "guestSha256": sha(HERE.parent / "guest.sh"),
        },
    )
    app = binding.project(BASE, row)
    run = "/work/guest/" + app.name + "/out/" + pins["runId"]
    guest(
        "observe",
        client.sdk,
        app,
        None,
        [
            PYTHON,
            "-IBS",
            "/trusted/toolchain/trials/general/observe.py",
            "--plan",
            "/operator/post",
            "--plan-sha256",
            row["planSha256"],
            "--manifest",
            "/operator/manifest.json",
            "--manifest-sha256",
            cfg["sdk"]["release"]["manifestSha256"],
            "--sdk-lock",
            "/sdk/sdk.lock.json",
            "--issued",
            "/operator/grant",
            "--authority-sha256",
            client.grant,
            "--run",
            run,
            "--elf-sha256",
            pins["elfSha256"],
        ],
    )
    guest(
        "inspect",
        client.sdk,
        app,
        None,
        [
            ADJUDICATE,
            "inspect",
            run,
            pins["reportSha256"],
            pins["strictRecordSha256"],
        ],
    )
    binding.inspection(BASE, row, cfg, pins, live)
    return run


def reference(doc, row):
    folder = REFERENCE / "raw"
    record = read(EVIDENCE / "reference.json")
    require(
        record["control"] == os.environ["GITHUB_SHA"]
        and record["run"] == int(os.environ["GITHUB_RUN_ID"])
        and canonical(record) == canonical(read(REFERENCE / "authenticated.json")),
        "foreign replay reference",
    )
    first_cfg = binding.assignment(
        doc, row["trial"], "primary", read(EVIDENCE / "config.json")
    )
    first, _, _ = custody.inspect(folder, record, doc, first_cfg, row, "primary")
    return first, binding.project(folder, row)


def verify_pair(sdk, row, pins, run, app, prior, previous):
    old = prior["publication"]
    require(
        old["runId"] != pins["runId"]
        and old["strictRecordSha256"] != pins["strictRecordSha256"],
        "reused run or checker record",
    )
    guest(
        "compare",
        sdk,
        app,
        previous,
        [
            ADJUDICATE,
            "compare",
            "/reference/" + app.name + "/out/" + old["runId"],
            old["reportSha256"],
            old["strictRecordSha256"],
            run,
            pins["reportSha256"],
            pins["strictRecordSha256"],
        ],
    )
    result = EVIDENCE / "compare/stdout"
    copy(result, OPERATOR / "comparison.json")
    pair = read(result)
    require(
        pair["format"] == "proven.reproduction.v1"
        and pair["original"]["scope"]["run"] == old["runId"]
        and pair["clean"]["scope"]["run"] == pins["runId"]
        and pair["original"]["seal"]["elf"] == old["elfSha256"]
        and pair["clean"]["seal"]["elf"] == pins["elfSha256"]
        and pair["differentExecutable"] is (old["elfSha256"] != pins["elfSha256"]),
        "inconsistent external comparison",
    )
    require(
        pair["differentExecutable"] is False,
        "ELF mismatch needs separate operator review of actual records",
    )
    return sha(result)


def assess(cfg, doc, row, role, host, sdk):
    control(cfg)
    previous = prior = comparison = None
    if role == "replay":
        prior, previous = reference(doc, row)
    workspace = custody.workspace(host, row)
    client = FixedCommands(cfg, sdk, row)
    run_id = exercise.exercise(client)
    require(
        run_id == client.proof and len(client.commands) == len(binding.COMMANDS),
        "incomplete or multiple SDK runs",
    )
    pins, live, _ = binding.native(BASE, row, run_id, cfg)
    worker.save("publication.json", pins)
    run = inspect_publication(doc, cfg, row, client, pins, live)
    app = binding.project(BASE, row)
    if prior:
        require(prior["workspace"] != workspace, "reused workspace")
        comparison = verify_pair(sdk, row, pins, run, app, prior, previous)
    status, oracle_pin = "REFERENCE_ONLY", None
    if role == "replay" or row["task"] != "AI10":
        req = binding.request(doc, row, cfg, pins, workspace, prior, comparison)
        worker.save("operator/judge.json", req)
        guest(
            "judge",
            sdk,
            app,
            previous,
            [
                PYTHON,
                "-IBS",
                "/trusted/toolchain/trials/judge/run.py",
                "--config",
                "/operator/judge.json",
                "--config-sha256",
                identity(req),
                "--run-id",
                run_id,
                "--output",
                "/result/judge",
                "--project",
                "/work/guest/" + app.name,
                "--elf",
                run + "/bin/" + token(live.elf.name),
            ],
        )
        result = binding.judged(EVIDENCE, req)
        require(result["status"] == "PASS", "frozen oracle did not pass")
        oracle_pin = sha(EVIDENCE / "output/judge/result.json")
        status = "OBSERVED"
    require(
        tree(TRUSTED) == read(EVIDENCE / "tools.json")["trusted"]
        and tree(OPERATOR / "post") == row["files"]
        and binding.native(BASE, row, run_id, cfg)[0] == pins,
        "changed input after inspection",
    )
    return {
        "format": "proven.assessment.worker.v1",
        "status": status,
        "role": role,
        "workspace": workspace,
        "trial": row["trial"],
        "planSha256": row["planSha256"],
        "assignmentSha256": identity(cfg),
        "ticketSha256": identity(doc),
        "commands": client.commands,
        "publication": pins,
        "authoritySha256": client.grant,
        "observerSha256": sha(EVIDENCE / "observe/stdout"),
        "inspectionSha256": sha(EVIDENCE / "inspect/stdout"),
        "comparisonSha256": comparison,
        "oracleSha256": oracle_pin,
    }


def run(doc, role, row):
    require(not os.environ.get("GH_TOKEN"), "unexpected credential in offline phase")
    host = read(EVIDENCE / "host.json")
    expected = hosted()
    require(
        all(expected[k] == host[k] for k in ("controller", "job", "runId", "image"))
        and host["job"] == role,
        "different runner",
    )
    measured = read(EVIDENCE / "config.json", row["configSha256"])
    cfg = binding.assignment(doc, row["trial"], role, measured)
    require(
        sha(EVIDENCE / "assignment.json") == identity(cfg)
        and tree(OPERATOR / "post") == row["files"]
        and canonical(
            ticket.checked(
                OPERATOR / "post", row["planSha256"], EVIDENCE / "config.json"
            )
        )
        == canonical({k: v for k, v in row.items() if k != "files"}),
        "changed sealed package",
    )
    sdk, release, before = release_import.install(cfg, BASE, EVIDENCE)
    try:
        record = assess(cfg, doc, row, role, host, sdk)
    finally:
        after = worker.package.inspect(sdk, release, EVIDENCE / "sdk.lock.json")
        worker.save("after.json", after)
        require(before == after, "changed SDK")
    binding.release(BASE, cfg, host)
    worker.save("assessment.json", record)
    print(record["status"], row["trial"], record["publication"]["runId"], flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("action", choices=["fetch", "run"])
    args = parser.parse_args()
    role, trial = os.environ["GITHUB_JOB"], os.environ["TRIAL"]
    doc = ticket.current()
    row = binding.select(doc, trial, role)
    try:
        (fetch if args.action == "fetch" else run)(doc, role, row)
    except Exception:
        if EVIDENCE.is_dir():
            write_once(
                EVIDENCE / (args.action + "-error.log"), traceback.format_exc().encode()
            )
        raise


if __name__ == "__main__":
    os.umask(0o077)
    main()
