"""Live development diagnostics calibration on the pinned external copy.

Runs only the reviewed Rust libtest driver. No application is executed, no
verdict is sought and these observations cannot replace CLI acceptance.
"""

import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from toolchain.actions import require, sha
from toolchain.invoke import run, write
from toolchain.m0.experiment import module_files
from toolchain.m0.warm import read

PROBE = REPO / "toolchain/cycle/link"
LOCK = REPO / "toolchain/library.lock.json"
CASES = (
    ("clean", None, 0, None),
    ("filtered", "round_trip", 0, None),
    ("missing", "no_such_function", 2, "noMatchingFunction"),
    ("syntax", None, 2, "syntax"),
    ("open", None, 4, "openGoal"),
    ("record", None, 4, "rejectedProof"),
    ("term", None, 4, "rejectedProof"),
    ("unrecognized", None, 6, "unrecognized"),
    ("truncated", "fragile_", 4, "openGoal"),
)


def fixture(root, name):
    """Use one small linked crate, changing only the designated file."""
    for part in ("app", "runtime"):
        shutil.copytree(PROBE / part, root / part)
    source = root / "app/src/main.rt"
    proof = root / "app/proofs/Lib.antt"
    replacements = {"syntax": "return ; ]", "open": "0", "unrecognized": "missing_name(n)"}
    if name in replacements:
        original = source.read_text()
        require(original.count("runtime::echo(n)") == 1, "changed fixture")
        source.write_text(original.replace("runtime::echo(n)", replacements[name]))
    if name in {"record", "term"}:
        # Keep the declared record type. Distinguish an invalid field name
        # from a located type mismatch in the intended proof term itself.
        field = "missing_field" if name == "record" else "returns-clause-unchanged"
        with proof.open("a") as out:
            out.write("""
use Rattle.probe_app.crate.needs as needs
pub round_trip {𝓁} : needs.round_trip-needs {𝓁}
round_trip = record { FIELD = λ known. known; }
""".replace("FIELD", field))
    if name == "truncated":
        # One unsatisfied equality per function. Each name is an
        # unambiguous prefix. The pinned renderer prints at most 100.
        with source.open("a") as out:
            for index in range(101):
                out.write(f"""
#[total]
pub fn fragile_{index:03d}(n: u32) -> u32
    ensures unchanged {{ result ≡ n }}
{{
    0
}}
""")


def tools(work):
    digest, filename = (work / "evidence/bazel.sha256").read_text().split()
    bazel = (work / filename).resolve(strict=True)
    require(bazel.is_relative_to(work / "home/.cache/bazelisk") and sha(bazel) == digest,
            "different Bazel")
    caches = list((work / "home/.cache/bazel").glob("_bazel_*/cache/repos/v1"))
    require(len(caches) == 1, "ambiguous repository cache")
    return dict(kind="prepared", bazel=str(bazel), bazelSha256=digest,
                upstream=str(work / "upstream/rattle"), repositoryCache=str(caches[0]))


def trial(work, case, cache_files):
    name, prefix, expected, _ = case
    root = work / "devtest"
    folder = work / "evidence/devtest" / name
    inputs = folder / "input"
    inputs.mkdir(parents=True)
    fixture(inputs, name)
    sealed = {part: module_files(inputs / part) for part in ("app", "runtime")}
    write(folder / "inputs.json", sealed)
    lock = read(LOCK)
    with tempfile.TemporaryDirectory(prefix=name + "-", dir=root) as scratch:
        area = Path(scratch)
        module = area / "module"
        shutil.copytree(inputs, module)
        for file in (".bazelversion", "MODULE.bazel.lock"):
            shutil.copyfile(REPO / file, module / file)
        (module / "MODULE.bazel").write_text(
            (REPO / "MODULE.bazel").read_text().replace(
                'path = "upstream/rattle"', 'path = "../../../upstream/rattle"'
            )
        )
        shutil.copytree(root / "upstream-cache", area / "upstream-cache")
        require(module_files(area / "upstream-cache") == cache_files, "different fresh library cache")
        write(folder / "request.json", dict(
            workspace=str(module), home=str(area / "home"), evidence=str(folder / "link"),
            compilerSha256=lock["compilerSha256"], libraryLock=str(LOCK),
            cacheArchiveSha256=lock["cacheSha256"], name="probe_app", inputs=str(folder / "inputs.json"),
            tools=tools(work), only=prefix, expected=expected,
        ))
        status = run(work, folder, "engine", [work / "engine-tests", "--ignored", "--exact",
            "engine::tests::authorized_development", "--nocapture"], seconds=2100,
            env={"PROVEN_ENGINE_REQUEST": str(folder / "request.json")})
        for file in (".bazelrc", "MODULE.bazel"):
            if (module / file).is_file():
                shutil.copyfile(module / file, folder / file)
        for part in sealed:
            require(module_files(module / part) == sealed[part], "fixture changed")
        for suffix in ("", ".verdict"):
            require(not (module / "bazel-bin/app" / ("probe_app" + suffix)).exists(),
                    "a trial produced a program or verdict")
        return status


def compare(folder, case, status):
    name, prefix, expected, kind = case
    link = folder / "link"
    require(not (link / "engine.json").exists() and not (link / "products").exists(),
            "a trial generated strict evidence")
    result = read(link / "development.json")
    attempts = result["attempts"]
    entries = result["diagnostics"]
    require(result["only"] == prefix and attempts[0]["only"] == prefix, "different filter")
    require(result["status"] == {0: "PASSED", 2: "USAGE", 4: "OPEN", 6: "ERROR"}[expected],
            "different development status")
    require(len(entries) == (101 if name == "truncated" else int(kind is not None))
            and all(row["kind"] == kind for row in entries), "unattributed diagnostics")
    for item in attempts:
        require(not item["timeout"] and item["exitCode"] == int(expected != 0),
                "different compiler process result")
        raw = (link / item["logRef"]).read_text()
        require(raw.count("\nerror: ") == item["emitted"], "different error count")
        for entry in item["diagnostics"]:
            require(entry["details"].strip() and entry["details"] in raw, "missing diagnostic text")
    if name == "truncated":
        require(attempts[0]["truncated"] and attempts[0]["reported"] == 101
                and attempts[0]["emitted"] == 100 and result["recovered"] == 1,
                "incomplete recovery")
        require({row["function"] for row in entries} == {f"fragile_{i:03d}" for i in range(101)},
                "incorrect filtered attribution")
    if kind == "openGoal":
        for row in entries:
            require(row["generatedSpan"]["path"] == "app/src/main.rt"
                    and [g["id"] for g in row["goals"]] == ["returns-clause-unchanged"],
                    "incorrect open goal")
    if kind == "rejectedProof":
        require(entries[0]["generatedSpan"]["path"] == "app/proofs/Lib.antt",
                "incorrect term location")
    require(status.code == 0 and not status.timed_out, "guest driver failed")


def main():
    work = Path.cwd()
    require(work == REPO / "out/build" and not work.is_symlink(), "private guest required")
    root = work / "devtest"
    require(root.resolve() == root and root.is_dir(), "missing private area")
    cache = root / "upstream-cache"
    require(cache.is_dir() and not cache.is_symlink() and
            not any(path.is_symlink() for path in cache.rglob("*")), "invalid cache")
    folder = work / "evidence/devtest"
    folder.mkdir()
    contents = module_files(cache)
    require(contents, "empty upstream cache")
    write(folder / "cache-files.json", contents)
    results = {}
    for case in CASES:
        status = trial(work, case, contents)
        try:
            compare(folder / case[0], case, status)
        except (ValueError, KeyError, OSError, TypeError, IndexError) as err:
            results[case[0]] = dict(matched=False, reason=str(err))
        else:
            results[case[0]] = dict(matched=True)
        print(case[0], results[case[0]], flush=True)
    require(contents == module_files(cache), "changed master cache")
    write(folder / "observations.json", results)
    require(all(row["matched"] for row in results.values()), "development calibration mismatch")


if __name__ == "__main__":
    main()
