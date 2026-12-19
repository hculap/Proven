"""T02. Exercise the reviewed generation adapter as a separate process."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
import tomllib
from pathlib import Path

if not __package__:  # Direct invocation under python3 -I -B.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "contract"

from . import Stale, cases, controller_run_id
from .openapi import OPERATIONS, ContractError, canonical, expect, unique

DIAGNOSTIC_FIELDS = {
    "phase",
    "code",
    "severity",
    "operationId",
    "propertyId",
    "goal",
    "sourceSpan",
    "generatedSpan",
    "facts",
    "message",
    "logRef",
    "suggestedAction",
}
REQUIRED_FILES = {
    "ir.json",
    "sources.json",
    "bindings.json",
    "openapi.json",
    "app/src/openapi.json",
    "app/src/main.rt",
    "app/BUILD.bazel",
    "app/specs/Lib.antt",
    "app/proofs/Lib.antt",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def inventory(root):
    """Compare every relative path, including output files not known to the oracle."""
    if root.is_symlink() or not root.is_dir():
        raise Stale(f"expected regular directory {root}")
    result = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ContractError(f"nonregular entry {name}")
        if path.is_file():
            result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def compare(first, second, *, only=None):
    names = set(first) | set(second) if only is None else set(only)
    changed = sorted(name for name in names if name not in first or first[name] != second.get(name))
    if changed:
        raise ContractError(f"generation differs in {changed}")


def valid_span(span, files):
    if not isinstance(span, dict) or span.get("path") not in files:
        return False
    source = files[span["path"]].split("\n")
    start = (span.get("line"), span.get("column"))
    end = (span.get("endLine"), span.get("endColumn"))
    if not all(type(n) is int and n >= 1 for n in start + end):
        return False
    return (
        start <= end
        and end[0] <= len(source)
        and start[1] <= len(source[start[0] - 1]) + 1
        and end[1] <= len(source[end[0] - 1]) + 1
    )


def diagnostic_keys(case, result):
    """Require a real diagnostic at the broken input."""
    diagnostics = result.get("diagnostics")
    if not isinstance(diagnostics, list):
        raise ContractError("JSON diagnostics array missing")
    keys = []
    anchored = False
    for diag in diagnostics:
        if not isinstance(diag, dict) or not DIAGNOSTIC_FIELDS.issubset(diag):
            raise ContractError("diagnostic lacks appendix C fields")
        if str(diag["severity"]).lower() != "error":
            continue
        if not all(isinstance(diag[key], str) and diag[key].strip() for key in ("phase", "code", "message")):
            raise ContractError("error without phase, code or message")
        for span in (diag["sourceSpan"], diag["generatedSpan"]):
            if valid_span(span, case.files) and span["path"] == cases.PHASE_FILE.get(case.phase):
                anchored |= span["line"] in case.lines
        keys.append([diag["phase"], diag["code"], diag["sourceSpan"], diag["generatedSpan"]])
    if case.exit_code == 0 and keys:
        raise ContractError("positive control emitted errors")
    if case.exit_code != 0 and not anchored:
        raise ContractError(f"missing error on {cases.PHASE_FILE[case.phase]} lines {case.lines}")
    return sorted(keys, key=canonical)


def invoke(settings, case, attempt):
    trial = settings.logs / case.name / str(attempt)
    trial.mkdir(parents=True)
    tested = trial / "fixture"
    output = trial / "output"
    output.mkdir()
    if case.phase in {"generate", "policy"}:
        shutil.copytree(settings.app, tested, copy_function=shutil.copyfile)
    else:
        tested.mkdir()
    for path, contents in case.files.items():
        (tested / path).write_text(contents, encoding="utf-8")
    initial = inventory(tested)
    command = [
        *settings.command,
        str(tested),
        str(output),
        "--profile",
        settings.profile,
        "--phase",
        case.phase,
    ]
    # The controller owns network isolation. Do not copy ambient credentials, a
    # caller's HOME, Python search paths or cached bytecode into the adapter.
    env = {
        "HOME": str(trial),
        "TMPDIR": str(trial),
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": str(attempt),
    }
    start = time.monotonic()
    record = {
        "runId": settings.run_id,
        "profile": settings.profile,
        "argv": command,
        "inputs": initial,
        "exit": None,
        "expected": case.exit_code,
    }
    try:
        with (trial / "stdout.json").open("xb") as out, (trial / "stderr.log").open("xb") as err:
            completed = subprocess.run(
                command,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                timeout=settings.timeout,
                check=False,
            )
        record["exit"] = completed.returncode
        if completed.returncode == 6 or completed.returncode < 0:
            raise RuntimeError(f"adapter error for {case.name}, exit {completed.returncode}")
        expect(f"{case.name} exit", completed.returncode, case.exit_code)
        compare(initial, inventory(tested))
        data = read_json(trial / "stdout.json")
        if not isinstance(data, dict):
            raise ContractError("expected exactly one JSON object on stdout")
        keys = diagnostic_keys(case, data)
        record["outputs"] = inventory(output)
        return output, record["outputs"], keys
    finally:
        record["elapsedSeconds"] = time.monotonic() - start
        (trial / "process.json").write_bytes(canonical(record))


def objects(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from objects(child)
    if isinstance(value, list):
        for child in value:
            yield from objects(child)


def validate_maps(root, expected):
    bindings = list(objects(read_json(root / "bindings.json")))
    for name in sorted({*expected, "openapi"}):
        if not any(record.get("operationId") == name or name in record for record in bindings):
            raise ContractError(f"missing binding for {name}")
    declaration = (root.parent / "fixture/api.toml").read_text(encoding="utf-8")
    spans = list(objects(read_json(root / "sources.json")))
    covered = set()
    for span in spans:
        if "line" in span and isinstance(span.get("path"), str):
            path = Path(span["path"])
            if path.is_absolute() or ".." in path.parts:
                raise ContractError(f"source map path escapes fixture {path}")
        if span.get("path") == "api.toml":
            if not valid_span(span, {"api.toml": declaration}):
                raise ContractError(f"invalid manifest location {span}")
            covered.update(range(span["line"], span["endLine"] + 1))
    if not covered:
        raise ContractError("missing manifest source locations")
    headings = {f"[route.{name}]" for name in expected}
    for i, line in enumerate(declaration.splitlines(), 1):
        if line.strip() in headings and i not in covered:
            raise ContractError(f"source map lacks route location {line}")


def validate_ir(root, profile):
    ir = read_json(root / "ir.json")
    records = ir["operations"]
    ids = [row["operationId"] for row in records]
    expected = tomllib.loads(cases.manifest(profile))["route"]
    expected_ids = set(expected)
    if "openapi" in ids:
        expected_ids.add("openapi")
    expect("IR operations", ids, sorted(expected_ids))
    for row in records:
        name = row["operationId"]
        needed = {"segments", "path", "query", "body", "responses", "symbol", "claims"}
        if not needed <= row.keys() or not (row["segments"] and row["responses"] and row["symbol"]):
            raise ContractError(f"incomplete {name} IR record")
        if {"location", "source", "sourceSpan", "generatedSpan", "line", "column"} & row.keys():
            raise ContractError(f"source location in {name} semantic IR")
        if name == "openapi":
            method, claims, access = "get", [], "none"
        else:
            method, *_, claims = OPERATIONS[name]
            access = expected[name]["access"]
        expect(name + " method", row["method"].lower(), method)
        expect(name + " claims", sorted(row["claims"]), claims)
        expect(name + " access", row["access"].lower(), access)
    validate_maps(root, expected)
    raw = (root / "openapi.json").read_bytes()
    if (
        canonical(read_json(root / "openapi.json")) != raw
        or (root / "app/src/openapi.json").read_bytes() != raw
    ):
        raise ContractError("OpenAPI must be canonical and embedded verbatim")


def numeric_replacements(original, changed, suffix):
    """Find old and new bound literals in the same source expression."""
    # This is a propagation check for the generator's plain numeric expressions.
    # It does not interpret Rattle or establish a validator's postcondition.
    marker = re.compile(r"(?<![0-9])" + "_?".join(str(cases.RANGE_MARKER)) + r"(?![0-9])")
    old = re.compile(r"(?<![0-9])1(?:_?0){6}(?![0-9])")
    comment = "//" if suffix == ".rt" else "--"

    def lines(source):
        for index, line in enumerate(source.splitlines(), 1):
            code = line.partition(comment)[0].strip()
            if not code or code.startswith(("/*", "*", "{-")) or '"' in code:
                continue
            yield index, code

    prior = {old.sub("1000000", line) for _, line in lines(original) if old.search(line)}
    for index, line in lines(changed):
        if marker.search(line) and marker.sub("1000000", old.sub("1000000", line)) in prior:
            yield index


def check_quantity_change(first, changed, profile):
    """Check observable propagation. V07 and behavioral tests separately check meaning."""
    marker = cases.RANGE_MARKER
    expected = read_json(first / "openapi.json")
    schemas = expected["components"]["schemas"]
    for model, field in (("Request", "quantity"), ("Receipt", "reserved")):
        prop = schemas[model]["properties"][field]
        expect(f"{model}.{field} baseline maximum", prop["maximum"], 1000000)
        prop["maximum"] = marker
    if profile == "extension":
        params = expected["paths"]["/inventory/{id}/can-reserve"]["get"]["parameters"]
        query = [p for p in params if p["in"] == "query" and p["name"] == "quantity"]
        expect("extension quantity parameters", len(query), 1)
        query[0]["schema"]["maximum"] = marker
    expect("OAS propagation", read_json(changed / "openapi.json"), expected)
    if read_json(first / "ir.json") == read_json(changed / "ir.json"):
        raise ContractError("changed quantity missing from semantic IR")
    sources = {}
    for folder, suffix in (("src", ".rt"), ("specs", ".antt")):
        matched = []
        for path in sorted((changed / "app" / folder).rglob("*" + suffix)):
            rel = path.relative_to(changed)
            original = (first / rel).read_text(encoding="utf-8")
            text = path.read_text(encoding="utf-8")
            if text == original:
                continue
            for index in numeric_replacements(original, text, suffix):
                matched.append({"path": rel.as_posix(), "line": index})
        if not matched:
            raise ContractError(f"{suffix} did not acquire the new Quantity bound")
        sources[suffix] = matched
    return sources


def generation(settings):
    declaration = cases.manifest(settings.profile)
    source = settings.app / "api.toml"
    expect("input profile", tomllib.loads(source.read_text(encoding="utf-8")), tomllib.loads(declaration))
    base = cases.Case("identical", "generate", {}, 0)
    first, hashes, _ = invoke(settings, base, 1)
    if missing := REQUIRED_FILES.difference(hashes):
        raise ContractError(f"generation omitted {sorted(missing)}")
    if any((first / name).stat().st_size == 0 for name in REQUIRED_FILES):
        raise ContractError("empty mandatory output")
    validate_ir(first, settings.profile)
    _, second, _ = invoke(settings, base, 2)
    compare(hashes, second)
    reordered = cases.Case("reordered", "generate", {"api.toml": cases.reorder(declaration)}, 0)
    moved_root, moved, _ = invoke(settings, reordered, 3)
    validate_ir(moved_root, settings.profile)
    compare(hashes, moved, only={"ir.json", "openapi.json"})
    range_case = cases.Case(
        "propagation", "generate", {"api.toml": cases.with_quantity_change(declaration)}, 0
    )
    changed, _, _ = invoke(settings, range_case, 4)
    validate_ir(changed, settings.profile)
    return {
        "files": hashes,
        "reordered": {k: moved[k] for k in ("ir.json", "openapi.json")},
        "quantitySources": check_quantity_change(first, changed, settings.profile),
    }


def run(settings, report):
    settings.app = settings.app.resolve(strict=True)
    if settings.logs.is_symlink():
        raise Stale("refusing to redirect the T02 evidence directory")
    settings.logs = settings.logs.resolve()
    if settings.logs.is_relative_to(settings.app):
        raise ValueError("the fresh T02 log directory must be outside the app")
    settings.logs.mkdir(parents=True, exist_ok=True)
    if any(settings.logs.iterdir()):
        raise Stale("T02 needs an empty evidence directory")
    before = inventory(settings.app)
    failures = report["failures"] = {}
    records = report["cases"] = {}
    try:
        report["generation"] = generation(settings)
    except (ContractError, KeyError, TypeError, json.JSONDecodeError) as exc:
        failures["generation"] = str(exc)
    for case in cases.cases(settings.profile):
        try:
            _, _, first = invoke(settings, case, 1)
            _, _, second = invoke(settings, case, 2)
            expect(f"{case.name} stable codes and spans", second, first)
            records[case.name] = {"exit": case.exit_code, "phase": case.phase, "codes": [k[1] for k in first]}
        except (ContractError, KeyError, TypeError, json.JSONDecodeError) as exc:
            failures[case.name] = str(exc)
    compare(before, inventory(settings.app))
    if failures:
        raise ContractError(f"{len(failures)} T02 checks failed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--app", type=Path, required=True)
    parser.add_argument("--logs", type=Path, required=True)
    parser.add_argument("--profile", choices=["base", "extension"], required=True)
    parser.add_argument("--run-id", help="controller ID, or set PROVEN_RUN_ID")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    settings = parser.parse_args()
    if settings.command[:1] == ["--"]:
        settings.command = settings.command[1:]
    if not settings.command or settings.timeout <= 0:
        parser.error("provide a trusted adapter command after -- and a positive per-call timeout")
    report = {"suite": "T02", "profile": settings.profile, "prdSha256": cases.PRD_SHA256}
    try:
        settings.run_id = report["runId"] = controller_run_id(settings.run_id)
        run(settings, report)
        report["status"] = "PASS"
        code = 0
    except Stale as exc:
        report.update(status="ERROR", reason=str(exc))
        code = 3
    except ContractError as exc:
        report.update(status="FAIL", reason=str(exc))
        code = 5
    except Exception as exc:  # noqa: BLE001 - preserve adapter errors, never count them as test passes.
        report.update(status="ERROR", reason=f"{type(exc).__name__}: {exc}")
        code = 6
    report["exit"] = code
    print(json.dumps(report, sort_keys=True))
    return code


if __name__ == "__main__":
    sys.exit(main())
