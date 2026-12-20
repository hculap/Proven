"""Independent pinned acceptance harness. No SDK command delegates here.

Only the protected offline CI profile may invoke this file. No application
paths supply Python, module imports, corpus values or reference answers.
"""

import hashlib
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parents[1]
OUT = Path.cwd()
WORK = next(p for p in HERE.parents if p.name == "build" and p.parent.name == "out")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def call(name, *args):
    with open(name + ".stdout", "xb") as stdout, open(name + ".stderr", "xb") as stderr:
        process = subprocess.run(
            args,
            check=False,
            stdin=subprocess.DEVNULL,
            env={},
            stdout=stdout,
            stderr=stderr,
            timeout=1200,
        )
    require(process.returncode in (0, 5), f"{name} exited {process.returncode}")
    record = json.loads(Path(name + ".stdout").read_text())
    require(record["exit"] == process.returncode, "inconsistent exit")
    return record


def observe(request):
    run = request["id"]
    profile = request["profile"]
    require(profile in ("base", "extension"), "different test profile")
    controlled = request["program"]
    identity = controlled["sha256"]
    require(sha(controlled["elf"]) == identity, "wrong executable")
    entries = request["cases"]
    require(all(c["kind"] == "wire" for c in entries), "unknown suite")
    cases = {c["id"] for c in entries}
    arguments = [
        sys.executable,
        "-IB",
        HERE / "tests/wire/run.py",
        "--run-id",
        run,
        "--logs",
        OUT / "observations",
        "--elf",
        controlled["elf"],
        "--sha256",
        identity,
        "--openapi",
        request["openapi"],
    ]
    if request["suite"]:
        arguments.extend(["--suite", request["suite"]])
    if profile == "extension":
        arguments.append("--extension")
    variants = request["variants"]
    for role, record in variants.items():
        require(
            role in ("instrumented", "pressure")
            and sha(record["elf"]) == record["sha256"],
            "invalid variant",
        )
        arguments.extend(
            [
                "--" + role + "-elf",
                record["elf"],
                "--" + role + "-sha256",
                record["sha256"],
            ]
        )
    observed = call("wire", *arguments)
    require(
        observed["runId"] == run
        and observed["profile"] == profile
        and observed["sha256"]["production"] == identity
        and observed["openapiSha256"] == sha(request["openapi"])
        and sha(controlled["elf"]) == identity,
        "foreign wire record",
    )
    require(
        observed["selectionOnly"] == bool(request["suite"])
        and set(observed["results"]) == cases,
        "coverage",
    )
    if not request["suite"] and not observed["exit"]:
        require(observed["completeWireCoverage"], "wire coverage")
    rows = {}
    for case, detail in sorted(observed["results"].items()):
        path = Path("observations") / detail["logRef"]
        require(
            path == Path("observations") / case / "events.jsonl" and path.is_file(),
            "missing events",
        )
        evidence = [str(path), "observations/wire.json"]
        good = detail["status"] == "PASS"
        if case == "T08":
            detail["probeSha256"] = observed["sha256"]["instrumented"]
        else:
            detail["executedSha256"] = identity
        if good and case == "T06":
            record = call(
                "schema",
                WORK / "validator/bin/python",
                "-IB",
                HERE / "tests/contract/openapi.py",
                "--profile",
                profile,
                "--run-id",
                run,
                "--document",
                request["openapi"],
                "--reference",
                HERE / f"tests/contract/reference/{profile}.openapi.json",
                "--embedded",
                Path(request["generated"]) / "app/src/openapi.json",
                "--http-body",
                OUT / "observations/T06/openapi.http.json",
            )
            good = record["status"] == "PASS"
            require(record["wire"]["productionSha256"] == identity, "foreign OAS check")
            evidence.extend(["schema.stdout", "observations/T06/openapi.http.json"])
            detail["validator"] = record
        reason = (
            "The live exchanges and evidence matched the independent expectations."
            if good
            else detail.get("reason", "Independent check failed.")
        )
        rows[case] = {
            "passed": good,
            "complete": not request["suite"],
            "reason": reason,
            "evidence": evidence,
            "detail": detail,
        }
    result = {
        "runId": run,
        "inputsSha256": request["inputsSha256"],
        "elfSha256": identity,
        "results": rows,
    }
    with open("result.json", "x", encoding="utf-8") as f:
        json.dump(result, f, sort_keys=True, allow_nan=False)
    return 0 if all(row["passed"] for row in rows.values()) else 5


if __name__ == "__main__":
    require(sys.argv[1:] == [str(OUT / "request.json")], "expected a private request")
    sys.exit(observe(json.loads((OUT / "request.json").read_text())))
