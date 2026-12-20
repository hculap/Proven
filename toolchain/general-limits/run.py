"""Replay the frozen G7 declaration boundaries with the R4 Rust inspector."""

import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile


REVISION = "b74b54673819aca898c15fd008427fe68ecacf2f"
SOURCES = (
    "tools/proven/src", "tools/proven/Cargo.toml", "tools/proven/Cargo.lock",
    ".bazelrc", ".bazelversion", "MODULE.bazel", "MODULE.bazel.lock",
    "framework/specs/Generality.antt", "toolchain/sdk/measure.rs",
    "toolchain/pins.env", "toolchain/upstream.sha256", "toolchain/library.lock.json",
    "toolchain/stdlib.json", "toolchain/edges.json", "toolchain/cycle/acceptance.lock.json",
    "examples/echo/policy/catalogue.json", "tests/general", "tests/wire",
)
CASES = {
    "list-cap-64": None,
    "list-cap-65": ("DECL_BOUND", "model.Detail.marks.max", "max must be an integer from 0 to 64",
                    "max = 65"),
    "object-depth-8": None,
    "object-depth-9": ("DECL_DEPTH", "model.Probe.stack",
                       "Cyclic schema or more than 8 nested containers", 'stack = "Layer2"'),
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def record(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def snapshot(folder):
    return {str(p.relative_to(folder)): sha(p.read_bytes())
            for p in sorted(folder.rglob("*")) if p.is_file()}


def unpack(root):
    # Use only the tagged source bytes. No untracked working files or build cache.
    raw = subprocess.check_output(
        ["/usr/bin/git", "--no-replace-objects", "-C", "/repo", "archive",
         "--format=tar", REVISION, "--", *SOURCES],
        env={"PATH": "/usr/bin", "GIT_NO_LAZY_FETCH": "1"}, timeout=60,
    )
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        require(archive.pax_headers.get("comment") == REVISION, "wrong source revision")
        for item in archive:
            path = root / item.name
            require(path.resolve() == path and path.is_relative_to(root), "unsafe archive path")
            if item.isdir():
                continue
            require(item.isfile(), "nonregular input")
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as f:
                f.write(archive.extractfile(item).read())
    return snapshot(root)


def capture(log, name, cwd, args, expected=0):
    args = list(map(str, args))
    record(log / (name + ".command.json"), {"cwd": str(cwd), "argv": args})
    result = subprocess.run(args, cwd=cwd, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=600)
    (log / (name + ".stdout")).write_bytes(result.stdout)
    (log / (name + ".stderr")).write_bytes(result.stderr)
    record(log / (name + ".exit"), result.returncode)
    require(result.returncode == expected, f"{name} exited {result.returncode}, expected {expected}")
    return result.stdout


def check(row, response):
    name = row["case"]
    expected = CASES[name]
    require(row["accept"] is (expected is None), f"{name} expectation drift")
    require(set(response) == {"exit", "diagnostics"} and type(response["exit"]) is int,
            f"{name} malformed result")
    if expected is None:
        require(response == {"exit": 0, "diagnostics": []}, f"{name} not accepted")
        return []
    code, key, message, marker = expected
    require(response["exit"] == 2 and response["diagnostics"], f"{name} did not reject declaration")
    before, _, _ = row["apiToml"].partition(marker)
    require(row["apiToml"].count(marker) == 1, f"{name} ambiguous field")
    line = 1 + before.count("\n")
    col = 1 + len(before.rsplit("\n", 1)[-1])
    span = dict(path="api.toml", line=line, column=col,
                endLine=line, endColumn=col + len(key.split(".")[-1]))
    for issue in response["diagnostics"]:
        require(issue["code"] == code and issue["phase"] == "declaration"
                and issue["severity"] == "error" and issue["exit"] == 2
                and issue["message"] == message and issue["facts"] == ["declaration key " + key],
                f"{name} wrong rejection")
        require(issue["sourceSpan"] == span, f"{name} wrong declaration span")
    return [d["code"] for d in response["diagnostics"]]


def exercise(folder, tmp):
    root = tmp / "source"
    inputs = unpack(root)
    record(folder / "inputs.json", inputs)
    target = tmp / "target"
    cargo = root / "tools/proven"
    capture(folder, "rustc", cargo, ["rustc", "--version", "--verbose"])
    capture(folder, "cargo", cargo, ["cargo", "--version"])
    capture(folder, "build", cargo, ["cargo", "build", "--bin", "proven-inspect",
                                     "--locked", "--offline", "--target-dir", target])
    binary = target / "debug/proven-inspect"
    identity = sha(binary.read_bytes())
    corpus = capture(folder, "cases", root, [sys.executable, "-IBS", "tests/general/boundaries.py"])
    rows = [json.loads(line) for line in corpus.splitlines()]
    require([r["case"] for r in rows] == list(CASES), "wrong case inventory")
    results = {}
    for row in rows:
        name = row["case"]
        data = row["apiToml"].encode("utf-8")
        require(sha(data) == row["sha256"], f"{name} declaration bytes changed")
        log = folder / name
        log.mkdir()
        fixture = log / "fixture"
        fixture.mkdir()
        (fixture / "api.toml").write_bytes(data)
        # Expectations and the optional echoWitness never enter the fixture.
        output = log / "output"
        output.mkdir()
        raw = capture(log, "inspect", output, [
            binary, root / "examples/echo", fixture, output,
            "--profile", "general", "--phase", "declaration",
        ], expected=0 if row["accept"] else 2)
        observed = json.loads(raw)
        codes = check(row, observed)
        require(not (log / "inspect.stderr").read_bytes() and not list(output.iterdir())
                and snapshot(fixture) == {"api.toml": sha(data)}, f"{name} unexpected side effect")
        results[name] = {"input": sha(data), "stdout": sha(raw), "codes": codes,
                         "expectedAcceptance": row["accept"], "exit": observed["exit"]}
    require(sha(binary.read_bytes()) == identity and snapshot(root) == inputs, "input drift")
    return {"status": "PASS", "inspectorSha256": identity, "cases": results}


def main(folder):
    os.umask(0o077)
    require(folder.resolve() == folder and folder.parent == Path("/reports"), "use /reports/NAME")
    folder.mkdir()
    meta = {"revision": REVISION, "runId": folder.name, "host": platform.machine(),
            "driverSha256": sha(Path(__file__).read_bytes()), "scope": "declaration only"}
    try:
        with tempfile.TemporaryDirectory(dir="/tmp") as name:
            result = exercise(folder, Path(name))
    except Exception as error:
        record(folder / "result.json", meta | {"status": "FAIL", "error": str(error),
                                                "logs": snapshot(folder)})
        raise
    record(folder / "result.json", meta | result | {"logs": snapshot(folder)})
    print(sha((folder / "result.json").read_bytes()), folder / "result.json")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
