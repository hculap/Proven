"""T13 supplement. Only the authenticated, isolated worker can exercise these phases."""

import argparse
import os
import shutil
import socket
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
if not __package__:
    sys.path.insert(0, str(REPO))
    __package__ = "toolchain.trials.extension"

from toolchain.trials.channel import identity, require
from toolchain.trials.judge import run as judge
from toolchain.trials.judge.records import direct, read, sha, tree, write

from . import inputs, queue, records, variants
from .variants import RECORD, WORK

ARCHIVE = REPO / "out/incoming-trial/session.tar.zst"
ROOT = REPO / "out/extension-input"
RUNTIME = RECORD / "terminal"


def context(trial):
    require(
        Path.cwd() == WORK
        and os.geteuid() != 0
        and os.uname().machine == "x86_64"
        and sys.flags.isolated
        and sys.flags.no_site
        and sys.dont_write_bytecode
        and {interface for _, interface in socket.if_nameindex()} == {"lo"}
        and os.environ.get("HOME") == str(WORK / "home")
        and os.environ.get("CARGO_NET_OFFLINE") == "true"
        and not any(
            k.startswith(("GITHUB", "GH_", "AWS_", "SSH_", "CODEX_"))
            for k in os.environ
        ),
        "expected the isolated toolchain image",
    )
    judge.readonly(REPO, ARCHIVE)
    doc = read(REPO / queue.POLICY)
    queue.schema(doc)
    meta = doc["archives"][trial]
    receipt = read(WORK / "evidence/worker.json")
    require(
        receipt["trial"] == trial
        and receipt["input"] == meta
        and receipt["worker"]["id"] == meta["job"]
        and sha(ARCHIVE) == meta["archiveSha256"],
        "different archived worker",
    )
    return doc, doc["approval"]["trials"][trial], meta


def stage(trial):
    doc, row, meta = context(trial)
    RECORD.mkdir(mode=0o700)
    write(RECORD / "ticket.json", doc)
    root = WORK / "review"
    inputs.unpack(ARCHIVE, root, row["snapshot"], row["runId"], meta)
    observed = records.inspect(root, trial, doc["approval"], meta)
    write(RECORD / "input.json", observed)
    slot, run = inputs.locations(root, row)
    require(sha(run / "bin/inventory") == row["elfSha256"], "foreign production")
    # Extraction deliberately resets modes. Only the published production file
    # will be executable in the observation image.
    (run / "bin/inventory").chmod(0o500)
    for origin, target, files in (
        (
            slot,
            "authority",
            [
                "receipt.json",
                "projection.json",
                "inspection.json",
                "inspect.json",
                "scope/scope.json",
                "grant/authority.json",
                "grant/authority.sha256",
            ],
        ),
        (
            run,
            "worker",
            [
                "report.json",
                "report.md",
                "inputs.json",
                "binding-audit.json",
                "openapi.json",
                "bin/publication.json",
                "diagnostics.jsonl",
                "mutations/observations.json",
            ],
        ),
    ):
        for path in files:
            dest = RECORD / target / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(direct(origin / path), dest)
    write(
        RECORD / "stage.json",
        {
            "trial": trial,
            "inputSha256": sha(RECORD / "input.json"),
            "archiveSha256": meta["archiveSha256"],
            "ticketSha256": identity(doc),
        },
    )


def restored(trial):
    doc, row, meta = context(trial)
    judge.readonly(ROOT)
    slot, run = inputs.locations(ROOT, row)
    judge.readonly(run, slot / "grant", run / "bin/inventory")
    observed = read(RECORD / "input.json")
    require(
        read(RECORD / "stage.json")
        == {
            "trial": trial,
            "inputSha256": identity(observed),
            "archiveSha256": meta["archiveSha256"],
            "ticketSha256": identity(doc),
        }
        and read(RECORD / "ticket.json") == doc
        and observed["issuance"] == row
        and sha(run / "bin/inventory") == row["elfSha256"]
        and sha(slot / "grant/authority.json") == row["authoritySha256"]
        and tree(run / "source") == observed["source"]
        and tree(run / "generated") == observed["generated"],
        "replaced stage or execution input",
    )
    return row, observed, slot, run


def request(trial, row, sdk, diagnostics):
    pins = judge.pins()
    result = {
        "format": "proven.oracle.request.v1",
        "task": "T13",
        "arm": "T13",
        "project": "inventory",
        "trial": trial,
        "planSha256": row["authoritySha256"],
        "sdkLockSha256": sdk,
        "driverSha256": pins["driverSha256"],
        "evaluatorSha256": pins["wireSha256"],
        "openapiSha256": inputs.EXTENSION_OAS,
        "diagnostics": diagnostics,
        **{
            k: row[k]
            for k in ("runId", "reportSha256", "strictRecordSha256", "elfSha256")
        },
    }
    judge.validate(result, row["runId"])
    return result


def build(trial):
    row, observed, slot, run = restored(trial)
    bundle = slot / "grant/bundle"
    inspected = variants.call(
        RECORD,
        "inspect",
        [
            WORK / "adjudicate",
            "inspect",
            run,
            row["reportSha256"],
            row["strictRecordSha256"],
        ],
        seconds=900,
    )
    require(
        inspected["observation"] == "strict" and inspected["run"] == run.name,
        "strict receipt or views not checked",
    )
    fresh = variants.generation(run, bundle, observed["generated"])
    variants.production(run, bundle, fresh, row)
    diagnostics = {}
    operator = RUNTIME / "operator"
    operator.mkdir(parents=True)
    for kind, role in (("counts", "instrumented"), ("pressure", "pressure")):
        path, pin = variants.build(kind, run, bundle, fresh)
        target = operator / role
        shutil.copyfile(path, target)
        target.chmod(0o500)
        diagnostics[role + "Sha256"] = pin
        require(sha(target) == pin, "substituted diagnostic publication")
    cfg = request(trial, row, observed["sdkLockSha256"], diagnostics)
    write(operator / "judge.json", cfg)
    (RUNTIME / "sdk").mkdir()
    lock = RUNTIME / "sdk/sdk.lock.json"
    shutil.copyfile(ROOT / "evidence/sdk.lock.json", lock)
    require(sha(lock) == cfg["sdkLockSha256"], "different installed SDK")
    for area in ("tests/wire", "toolchain/trials/judge"):
        dest = RUNTIME / "trusted" / area
        dest.mkdir(parents=True)
        for path in sorted((REPO / area).glob("*.py")):
            if not path.name.startswith("test_"):
                shutil.copyfile(direct(path), dest / path.name)
        require(
            judge.modules(dest, True) == judge.modules(REPO / area),
            "different observation modules",
        )
    (RUNTIME / "output").mkdir(mode=0o700)
    write(
        RECORD / "launch.json",
        {
            "requestSha256": identity(cfg),
            "trial": trial,
            "snapshot": row["snapshot"],
            "runId": row["runId"],
            "elfSha256": row["elfSha256"],
            "inputSha256": identity(observed),
            "pythonSha256": sha(Path("/usr/bin/python3.12")),
            "operator": tree(operator),
            "sdk": tree(RUNTIME / "sdk"),
            "trusted": tree(RUNTIME / "trusted"),
        },
    )


def wire(record, trial, row, observed):
    terminal = record / "terminal"
    launch = read(record / "launch.json")
    cfg = read(terminal / "operator/judge.json", launch["requestSha256"])
    require(
        cfg == request(trial, row, observed["sdkLockSha256"], cfg["diagnostics"])
        and launch["inputSha256"] == identity(observed)
        and launch["trial"] == trial
        and launch["snapshot"] == row["snapshot"]
        and launch["runId"] == row["runId"]
        and launch["elfSha256"] == row["elfSha256"]
        and launch["sdk"] == {"sdk.lock.json": cfg["sdkLockSha256"]}
        and judge.modules(terminal / "trusted/toolchain/trials/judge", True)
        == cfg["driverSha256"]
        and judge.modules(terminal / "trusted/tests/wire", True)
        == cfg["evaluatorSha256"]
        and set(launch["operator"]) == {"instrumented", "pressure", "judge.json"}
        and all(
            tree(terminal / k) == launch[k] for k in ("operator", "trusted", "sdk")
        ),
        "different observer inputs",
    )
    for kind, role in (("counts", "instrumented"), ("pressure", "pressure")):
        program = record / kind / "link/products/inventory"
        require(
            sha(program)
            == sha(terminal / "operator" / role)
            == cfg["diagnostics"][role + "Sha256"]
            == read(record / kind / "audit-tests.json")["program"]["archivedSha256"],
            "different diagnostic program",
        )
    output = terminal / "output/judge"
    result = read(output / "result.json")
    run = inputs.DEST / row["snapshot"] / "project/out" / row["runId"]
    expected = [
        "/usr/bin/python3.12",
        "-IBS",
        "/trusted/tests/wire/run.py",
        "--run-id",
        run.name,
        "--logs",
        "/result/judge/oracle",
        "--elf",
        str(run / "bin/inventory"),
        "--sha256",
        cfg["elfSha256"],
        "--openapi",
        str(run / "openapi.json"),
        "--extension",
    ]
    for role in ("instrumented", "pressure"):
        expected.extend(
            [
                f"--{role}-elf",
                "/operator/" + role,
                f"--{role}-sha256",
                cfg["diagnostics"][role + "Sha256"],
            ]
        )
    require(
        read(output / "launch.json")
        == {
            "argv": expected,
            "requestSha256": launch["requestSha256"],
            "pythonSha256": launch["pythonSha256"],
        },
        "different observer invocation",
    )
    evidence = tree(output)
    evidence.pop("result.json")
    require(
        result["format"] == "proven.oracle.result.v1"
        and result["scope"] == "FROZEN_ORACLE_ONLY"
        and result["requestSha256"] == launch["requestSha256"]
        and result["logs"] == evidence
        and result["oracleExit"] == result["exit"] == 0
        and result["status"] == "PASS"
        and result["completeWireCoverage"] is True
        and all(
            result[k] == cfg[k]
            for k in (
                "task",
                "trial",
                "arm",
                "project",
                "runId",
                "planSha256",
                "sdkLockSha256",
                "driverSha256",
                "evaluatorSha256",
                "elfSha256",
                "openapiSha256",
            )
        ),
        "foreign, omitted or incomplete wire observations",
    )
    return judge.reviewed_output(output, cfg, 0, None)


def complete(trial):
    row, observed, _, run = restored(trial)
    summary = wire(RECORD, trial, row, observed)
    http = RUNTIME / "output/judge/oracle/T06/openapi.http.json"
    schema = variants.call(
        RECORD,
        "schema",
        [
            WORK / "validator/bin/python",
            "-IB",
            REPO / "tests/contract/openapi.py",
            "--run-id",
            run.name,
            "--profile",
            "extension",
            "--document",
            run / "openapi.json",
            "--reference",
            REPO / "tests/contract/reference/extension.openapi.json",
            "--embedded",
            RECORD / "T02/identical/1/output/app/src/openapi.json",
            "--http-body",
            http,
        ],
        seconds=120,
    )
    require(
        schema["wire"]["productionSha256"] == row["elfSha256"]
        and schema["runId"] == run.name
        and schema["status"] == "PASS"
        and schema["exit"] == 0
        and len(schema["operations"]) == 4
        and set(schema["sha256"].values()) == {inputs.EXTENSION_OAS}
        and schema["wire"]["recordSha256"] == sha(http.parents[1] / "wire.json"),
        "foreign or incomplete independent OpenAPI validation",
    )
    # Release credit is an external decision. This receipt never amends the
    # participant's command history, app files, standalone report or gate state.
    receipt = {
        "format": "proven.extension.observed.v1",
        "trial": trial,
        "worker": row,
        "scope": "SUPPLEMENTAL_ONLY",
        "status": "PASS",
        "completedNs": time.time_ns(),
        "sourceId": observed["history"]["sourceId"],
        "absentParticipantDiagnostics": observed["history"]["absentDiagnostics"],
        "ticketSha256": sha(RECORD / "ticket.json"),
        "archiveSha256": observed["acquisition"]["archiveSha256"],
        "inputSha256": identity(observed),
        "publication": summary["sha256"],
        "requests": {
            name: item["exchanges"] for name, item in summary["results"].items()
        },
        "completeWireCoverage": True,
        "logs": tree(RECORD),
    }
    write(RECORD / "supplement.json", receipt)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = {"stage": stage, "build": build, "complete": complete}
    parser.add_argument("step", choices=actions)
    parser.add_argument("--trial", required=True)
    args = parser.parse_args()
    actions[args.step](args.trial)


if __name__ == "__main__":
    os.umask(0o077)
    main()
