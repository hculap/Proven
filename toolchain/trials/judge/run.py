"""Private post-submission runner for the independently frozen trial oracles."""

import argparse
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).absolute().parent
TRUSTED = HERE.parents[2]
if not __package__:
    sys.path.insert(0, str(TRUSTED))
    __package__ = "toolchain.trials.judge"

from . import comparison
from .records import (
    checksum,
    decode,
    digest,
    direct,
    encode,
    exact,
    publication,
    read,
    require,
    sha,
    token,
    tree,
    write,
)

GENERAL = TRUSTED / "tests/trials/oracles"
WIRE = TRUSTED / "tests/wire"
SDK = Path("/sdk/sdk.lock.json")
OPERATOR = Path("/operator")
RECORDS = {"AI03", "AI07", "AI08"}
PROJECTS = {
    "T13": "inventory",
    "G7": "voting-api",
    "AI01": "ready-api",
    "AI02": "ready-api",
    "AI03": "occupancy-api",
    "AI04": "larger-api",
    "AI05": "advance-api",
    "AI06": "credits-api",
    "AI07": "boundary-api",
    "AI08": "controls-api",
    "AI09": "grade-api",
    "AI10": "ready-api",
}
POLICIES = {
    "A": "aaaee00e510a74c1d5887648059a152f54723eb646937df81fcd0766f3122b15",
    "B": "1ca9705b6b72e26edc0fe50548b04530279a0214948f379c1cbc7a5da1294e52",
    "C": "433748e7d66dc4fd6c2d385aca63a1748266e41fb7f7b08e29e5e4348dd617e7",
}
GENERAL_PIN = "01a663c3dcb90dbef39ed13edf429c7481d3fcbd9bd6cc08c14498555f75af1f"
WIRE_PIN = "9b5f14b496dd43678ddf1db4dd6fe3113691dae683179796eb04ebf97122da4f"
EXTENSION_OAS = "1455725c3421f3f128391d740a784201ce82ddae550d642eb34d6b59ea476577"


def modules(directory, guest=False):
    selected = {}
    for path in direct(directory, True).iterdir():
        if not guest and path.name == "__pycache__":
            continue
        direct(path)
        if path.name == "README.md" or re.fullmatch("test_[a-z0-9_]+[.]py", path.name):
            continue
        require(path.suffix == ".py", "unreviewed observer dependency")
        selected[path.name] = sha(path)
    return digest(encode(selected))


def pins():
    result = {
        "driverSha256": modules(HERE),
        "evaluatorSha256": modules(GENERAL),
        "wireSha256": modules(WIRE),
    }
    require(
        result["evaluatorSha256"] == GENERAL_PIN and result["wireSha256"] == WIRE_PIN,
        "changed frozen oracle",
    )
    return result


def validate(cfg, run_id):
    names = "format task arm trial planSha256 sdkLockSha256 driverSha256 evaluatorSha256 runId project"
    task, arm = cfg["task"], cfg["arm"]
    require(
        cfg["format"] == "proven.oracle.request.v1"
        and re.fullmatch("[0-9a-f]{32}", cfg["trial"])
        and task in PROJECTS
        and cfg["project"] == PROJECTS[task]
        and (arm == task if task in ("T13", "G7") else arm in ("A", "B", "C"))
        and cfg["runId"] == token(run_id)
        and cfg["evaluatorSha256"] == (WIRE_PIN if task == "T13" else GENERAL_PIN),
        "wrong trial, project, arm, run or frozen evaluator",
    )
    if task in RECORDS:
        names += " evidenceSha256"
        if task == "AI08":
            names += " policySha256"
            require(cfg["policySha256"] == POLICIES[arm], "wrong frozen refusal policy")
    else:
        names += " reportSha256 strictRecordSha256 elfSha256 openapiSha256"
        if task == "AI10":
            names += " comparison"
        if task == "T13":
            require(cfg["openapiSha256"] == EXTENSION_OAS, "wrong T13 projection")
            if "diagnostics" in cfg:
                names += " diagnostics"
                extra = exact(cfg["diagnostics"], "instrumentedSha256 pressureSha256")
                require(
                    len({checksum(v) for v in [cfg["elfSha256"], *extra.values()]})
                    == 3,
                    "duplicate diagnostic build",
                )
    for key, value in exact(cfg, names).items():
        if key.endswith("Sha256"):
            checksum(value)


def readonly(*paths):
    for path in paths:
        require(
            os.statvfs(path).f_flag & os.ST_RDONLY, f"writable operator input {path}"
        )


def guest(config, cfg):
    require(
        os.uname().sysname == "Linux"
        and os.uname().machine == "x86_64"
        and os.geteuid() != 0
        and sys.flags.isolated
        and sys.dont_write_bytecode
        and TRUSTED == Path("/trusted")
        and config == OPERATOR / "judge.json"
        and {name for _, name in socket.if_nameindex()} == {"lo"}
        and any(
            "avx2" in line.split()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("flags")
        )
        and not any(
            k.startswith(("GITHUB", "GH_", "AWS_", "SSH_", "CODEX_"))
            for k in os.environ
        )
        and os.environ.get("PROVEN_RUN_ID", cfg["runId"]) == cfg["runId"],
        "requires an isolated non-root offline x86 guest and the assigned run",
    )
    evaluator = WIRE if cfg["task"] == "T13" else GENERAL
    readonly(TRUSTED, HERE, evaluator, OPERATOR, config, SDK.parent, SDK)
    require(
        sha(SDK) == cfg["sdkLockSha256"]
        and modules(HERE, True) == cfg["driverSha256"]
        and modules(evaluator, True) == cfg["evaluatorSha256"],
        "changed driver, evaluator or installed SDK",
    )


def executable(path, pin):
    readonly(path)
    require(
        sha(path) == pin and os.access(path, os.X_OK), "unavailable or changed binary"
    )
    with path.open("rb") as f:
        header = f.read(20)
    require(
        header[:7] == b"\x7fELF\x02\x01\x01"
        and header[16:20] in (b"\x02\x00>\x00", b"\x03\x00>\x00"),
        "expected a native x86-64 ELF",
    )


def active_run(cfg, project, elf):
    extension = cfg["task"] == "T13"
    if extension:
        require(
            re.fullmatch(r"/work/operator/issued/[0-9a-f]{64}/project", str(project)),
            "wrong projected extension path",
        )
    else:
        require(
            project == Path("/work/guest") / cfg["project"],
            "wrong assigned project path",
        )
    root = project / "out" / cfg["runId"]
    readonly(
        project,
        root,
        root / "source",
        root / "generated",
        root / "openapi.json",
        root / "bin/publication.json",
        root / "report.json",
    )
    active = publication(
        root,
        cfg,
        cfg["sdkLockSha256"],
        "extension" if extension else "general-v1",
        "inventory" if extension else "study-" + cfg["task"].lower(),
    )
    require(
        elf == active.elf and tree(project, project=True) == active.source,
        "changed project or foreign publication path",
    )
    if extension:
        publication_files = active.report["inputs"]["files"]
        checksum(publication_files["authority/reviews/inventory-t13.json"])
        require(
            publication_files["authority/references/inventory-t13.json"]
            == EXTENSION_OAS,
            "wrong extension reference",
        )
    executable(elf, cfg["elfSha256"])
    return active


def evidence(cfg):
    root = OPERATOR / "evidence"
    readonly(direct(root, True), root / "index.json")
    index = read(root / "index.json", cfg["evidenceSha256"])
    files = tree(root)
    require(
        files == {**index["files"], "index.json": cfg["evidenceSha256"]},
        "different reviewed material",
    )
    if cfg["task"] == "AI03":
        require(
            read(root / "review.json")["executable"] is False,
            "this campaign authorizes written formalization only",
        )
    if cfg["task"] == "AI08":
        require(files["policy.json"] == cfg["policySha256"], "different refusal policy")
    return root


def invocation(cfg, project, elf, output):
    task = cfg["task"]
    wire = task == "T13"
    argv = [
        str(Path(sys.executable).resolve()),
        "-IBS",
        str((WIRE if wire else GENERAL) / "run.py"),
    ]
    if not wire:
        argv.append(task)
        if task != "G7":
            argv += ["--arm", cfg["arm"]]
    argv += [
        "--run-id",
        cfg["runId"],
        "--logs" if wire else "--output",
        str(output / "oracle"),
    ]
    pin = None
    if task in RECORDS:
        require(
            project is None and elf is None,
            "written or refusal review cannot launch an app",
        )
        folder, pin = evidence(cfg), cfg["evidenceSha256"]
    else:
        active = active_run(cfg, project, elf)
        argv += [
            "--elf",
            str(elf),
            "--sha256",
            cfg["elfSha256"],
            "--openapi",
            str(active.root / "openapi.json"),
        ]
        if wire:
            argv.append("--extension")
            for role in ("instrumented", "pressure") if "diagnostics" in cfg else ():
                path, expected = OPERATOR / role, cfg["diagnostics"][role + "Sha256"]
                executable(path, expected)
                argv += [f"--{role}-elf", str(path), f"--{role}-sha256", expected]
        else:
            argv += ["--openapi-sha256", cfg["openapiSha256"]]
        if task == "AI10":
            folder = output / "paired"
            prior = Path("/reference") / cfg["project"] / "out"
            external = OPERATOR / "comparison.json"
            readonly(direct(prior, True), external)
            pin = comparison.prepare(cfg, active, prior, external, folder)
    if pin:
        argv += ["--evidence", str(folder), "--evidence-sha256", pin]
    if task == "AI08":
        argv += ["--policy-sha256", cfg["policySha256"]]
    return argv, pin


def reviewed_output(root, cfg, code, pin):
    """Cross-check a saved raw oracle transcript before returning its scoped result."""
    wire = cfg["task"] == "T13"
    name = "wire.json" if wire else "report.json"
    logs = root / "oracle"
    result = direct(logs / name).read_bytes()
    doc = decode(result)
    require(
        result == direct(root / "stdout").read_bytes()
        and doc["runId"] == cfg["runId"]
        and type(doc["exit"]) is int
        and doc["exit"] == code
        and doc["status"]
        == (
            ("ERROR" if wire else "UNAVAILABLE")
            if code in (3, 6)
            else {0: "PASS", 5: "FAIL"}[code]
        )
        and doc["openapiSha256"] == cfg.get("openapiSha256"),
        "inconsistent oracle result",
    )
    if wire:
        hashes = {"production": cfg["elfSha256"]}
        if "diagnostics" in cfg:
            hashes.update(
                {
                    k: cfg["diagnostics"][k + "Sha256"]
                    for k in ("pressure", "instrumented")
                }
            )
        require(
            doc["scope"] == "wire"
            and doc["profile"] == "extension"
            and doc["selectionOnly"] is False
            and doc["sha256"] == hashes
            and doc["completeWireCoverage"] is (code == 0 and "diagnostics" in cfg),
            "different extension coverage or image",
        )
        if code == 0:
            omitted = [] if "diagnostics" in cfg else ["T08"]
            require(
                doc["omitted"] == omitted
                and doc["results"].keys()
                == {"T04", "T05", "T06", "T07", "T08", "T09", "T13"} - set(omitted)
                and all(
                    v["status"] == "PASS"
                    and v["exchanges"] > 0
                    and direct(logs / k / "events.jsonl").stat().st_size
                    for k, v in doc["results"].items()
                )
                and sha(logs / "T06/openapi.http.json") == cfg["openapiSha256"],
                "incomplete T13 transcripts",
            )
    else:
        files = tree(logs)
        files.pop(name)
        require(
            doc["scope"] == "INDEPENDENT_ORACLE"
            and doc["proofStatus"] == "UNVERIFIED"
            and doc["task"] == cfg["task"]
            and doc["arm"] == (None if cfg["task"] == "G7" else cfg["arm"])
            and doc["evaluatorSha256"] == cfg["evaluatorSha256"]
            and doc["elfSha256"] == cfg.get("elfSha256")
            and doc["evidenceSha256"] == pin
            and doc["policySha256"] == cfg.get("policySha256")
            and doc["logs"] == files
            and "events.jsonl" in files,
            "incomplete or foreign oracle transcript",
        )
    return doc


def judge(
    config: Path,
    config_sha256: str,
    project: Path | None,
    run_id: str,
    elf: Path | None,
    output: Path,
) -> dict:
    """Apply one preauthorized scope. No CLI, proof, operator or candidate import."""
    require(
        output.parent == Path("/result") and token(output.name),
        "output must be a fresh /result child",
    )
    direct(output.parent, True)
    output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    result = {
        "format": "proven.oracle.result.v1",
        "scope": "FROZEN_ORACLE_ONLY",
        "requestSha256": config_sha256,
        "runId": run_id,
    }
    try:
        require(config == OPERATOR / "judge.json", "wrong operator request path")
        cfg = read(config, checksum(config_sha256))
        validate(cfg, run_id)
        guest(config, cfg)
        result.update(
            {
                k: cfg[k]
                for k in (
                    "task",
                    "arm",
                    "trial",
                    "planSha256",
                    "project",
                    "sdkLockSha256",
                    "driverSha256",
                    "evaluatorSha256",
                )
            }
        )
        argv, pin = invocation(cfg, project, elf, output)
        result.update(
            evidenceSha256=pin,
            elfSha256=cfg.get("elfSha256"),
            openapiSha256=cfg.get("openapiSha256"),
        )
        write(
            output / "launch.json",
            {
                "argv": argv,
                "requestSha256": config_sha256,
                "pythonSha256": sha(Path(argv[0])),
            },
        )
        with (
            (output / "stdout").open("xb") as stdout,
            (output / "stderr").open("xb") as stderr,
        ):
            child = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=stdout,
                stderr=stderr,
                cwd="/tmp",
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "TMPDIR": "/tmp"},
                close_fds=True,
                check=False,
            )
        code = child.returncode
        result["oracleExit"] = code
        require(code in (0, 3, 5, 6), "oracle execution did not complete")
        require(sha(config) == config_sha256, "request drift")
        guest(config, cfg)
        if cfg["task"] not in RECORDS:
            active_run(cfg, project, elf)
        else:
            evidence(cfg)
        if cfg["task"] == "AI10":
            paired = output / "paired"
            index = read(paired / "index.json", pin)
            require(
                tree(paired) == {**index["files"], "index.json": pin},
                "changed paired trees",
            )
        doc = reviewed_output(output, cfg, code, pin)
        if "completeWireCoverage" in doc:
            result["completeWireCoverage"] = doc["completeWireCoverage"]
        result.update(status=doc["status"], exit=code)
    except (
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
        AttributeError,
        IndexError,
    ) as error:
        result.update(status="REFUSED", exit=3, reason=str(error))
    except OSError as error:
        result.update(status="UNAVAILABLE", exit=6, reason=str(error))
    result.update(logs=tree(output), elapsedNs=time.monotonic_ns() - started)
    write(output / "result.json", result)
    return result


def main():
    if sys.argv[1:] == ["--pins"]:
        print(encode(pins()).decode())
        return 0
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("config", "config-sha256", "project", "run-id", "elf", "output"):
        parser.add_argument(
            "--" + name,
            type=str if name in ("config-sha256", "run-id") else Path,
            required=name not in ("project", "elf"),
        )
    try:
        result = judge(**vars(parser.parse_args()))
    except (OSError, ValueError) as error:
        result = {"status": "UNAVAILABLE", "exit": 6, "reason": str(error)}
    print(encode(result).decode())
    return result["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
