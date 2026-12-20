"""Independent linked action replays and two fresh diagnostic builds for T13."""

import difflib
import shutil
from pathlib import Path

from toolchain.invoke import run
from toolchain.m0.experiment import success
from toolchain.trials.channel import require
from toolchain.trials.judge.records import direct, read, sha, tree, write

from .inputs import EXTENSION_OAS, HERE, REPO, overlay

WORK = REPO / "out/build"
RECORD = WORK / "evidence/extension"
LIBRARY = REPO / "toolchain/library.lock.json"
DRIVER = "engine::tests::authorized_guest"


def call(folder, name, args, seconds=300):
    target = folder / (name + ".json")
    success(run(WORK, folder, name, args, seconds=seconds, stdout=target, env={}))
    return read(target)


def generation(root, bundle, archived):
    """Use the unmodified T02 harness including all rejection and propagation controls."""
    source = root / "source"
    base = bundle / overlay.BASE
    inspect = WORK / "rust-build/debug/proven-inspect"
    out = RECORD / "prior"
    out.mkdir()
    original = call(
        RECORD,
        "base",
        [inspect, base, base, out, "--profile", "base", "--phase", "generate"],
    )
    require(
        original["exit"] == 0
        and sha(out / "openapi.json")
        == sha(REPO / "tests/contract/reference/base.openapi.json"),
        "wrong predecessor",
    )
    python = ["/usr/bin/python3.12", "-IBS"]
    result = call(
        RECORD,
        "generation",
        [
            *python,
            REPO / "tests/contract/generation.py",
            "--app",
            source,
            "--profile",
            "extension",
            "--logs",
            RECORD / "T02",
            "--run-id",
            root.name,
            "--",
            *python,
            HERE / "generation.py",
            inspect,
            WORK / "extension-inspect",
            source,
            base,
        ],
    )
    fresh = RECORD / "T02/identical/1/output"
    require(
        result["suite"] == "T02"
        and result["profile"] == "extension"
        and result["status"] == "PASS"
        and not result["failures"]
        and result["runId"] == root.name
        and result["exit"] == 0
        and tree(fresh)
        == tree(RECORD / "T02/identical/2/output")
        == result["generation"]["files"]
        == archived
        and sha(fresh / "app/specs/Generality.antt")
        == sha(REPO / "framework/specs/Generality.antt")
        and sha(out / "app/specs/G7Declaration.antt")
        == sha(fresh / "app/specs/G7Prior0Declaration.antt")
        and sha(fresh / "openapi.json")
        == sha(fresh / "app/src/openapi.json")
        == EXTENSION_OAS
        and sha(REPO / "tests/contract/reference/extension.openapi.json")
        == EXTENSION_OAS,
        "wrong T02 production, history, proof or embedded OpenAPI",
    )
    common = bundle / "framework/runtime-tests.json"
    app = read(source / "policy/unit.json")
    require(
        sha(common) == sha(REPO / "framework/runtime-tests.json")
        and set(app) == {"//app:inventory_test"}
        and set(read(common)) == {"//runtime:runtime_test"},
        "foreign test suite roster",
    )
    write(RECORD / "expected-tests.json", app | read(common))
    return fresh


def workspace(kind, folder, generated, bundle):
    module = WORK / kind / "module"
    module.mkdir(parents=True)
    for name, src in (("app", generated / "app"), ("runtime", bundle / "runtime")):
        shutil.copytree(src, module / name, copy_function=shutil.copyfile)
    measured = {k: tree(module / k) for k in ("app", "runtime")}
    original = tree(REPO / "runtime")
    original.pop("README.md", None)
    require(
        measured["app"] == tree(generated / "app") and measured["runtime"] == original,
        "unrelated runtime or generated source",
    )
    write(folder / "inputs.json", measured)
    return module


def audit(
    mode,
    folder,
    root,
    bundle,
    generated,
    module,
    link,
    tests,
    original=(),
    label="audit",
):
    """Reconstruct verdict, publication, harness and historical receipts from raw captures."""
    record = read(link / "engine.json")
    suite = RECORD / "expected-tests.json" if tests else "-"
    observed = call(
        folder,
        "audit-tests" if tests else label,
        [
            WORK / "extension-inspect",
            "audit",
            mode,
            root / "source",
            generated,
            bundle / overlay.BASE,
            RECORD / "prior",
            module,
            link,
            folder / "inputs.json",
            suite,
            *original,
        ],
        seconds=900,
    )
    program = observed["program"]
    elf = link / "products/inventory"
    digest = sha(elf)
    require(
        record["kind"] == "BUILT"
        and record["program"] == program
        and bool(observed["tests"]) is tests
        and observed["tests"] == record.get("tests")
        and digest == program["archivedSha256"] == sha(elf.with_suffix(".verdict"))
        and observed["negative"].keys() == {"missing", "substituted"}
        and {k: tree(module / k) for k in ("app", "runtime")}
        == read(folder / "inputs.json"),
        "incomplete action, test, source, verdict or publication record",
    )
    if mode == "generate":
        require(
            observed["binding"] == read(root / "binding-audit.json")
            and sha(root / "bin/inventory") == digest,
            "different binding or executable",
        )
    else:
        require(
            observed["prior"] == read(RECORD / "production/audit.json")["prior"],
            "different production predecessor",
        )
    return elf, digest


def production(root, bundle, fresh, row):
    """No production build. The only acceptable executable is the measured publication."""
    folder = RECORD / "production"
    folder.mkdir()
    grant = read(bundle.parent / "authority.json")
    module = workspace("production", folder, fresh, bundle)
    approved = Path(grant["application"]) / "out" / root.name
    lock = read(LIBRARY)
    for rel, tests, name in (
        ("build", False, "program"),
        ("tests/unit", True, "unit"),
        ("mutations/M-UNCHANGED", False, "control"),
    ):
        request = read(root / rel / "request.json")
        link = root / rel / "link"
        workspace_path = Path(request["root"])
        worker = str(approved / rel / "link")
        require(
            request["runId"] == root.name
            and request["name"] == request["project"] == "inventory"
            and request["profile"] == "extension"
            and request["link"] == worker
            and workspace_path.is_relative_to(Path(grant["private"]))
            and ".." not in workspace_path.parts
            and str(workspace_path) == request["root"]
            and request["revision"] == grant["revision"]
            and request["compiler"] == lock["compilerSha256"]
            and request["cache"] == lock["cacheSha256"],
            "different worker build request",
        )
        _, digest = audit(
            "generate",
            folder,
            root,
            bundle,
            fresh,
            module,
            link,
            tests,
            [workspace_path, worker],
            "audit-control" if name == "control" else "audit",
        )
        require(digest == row["elfSha256"], "wrong production publication")
        shutil.copyfile(root / rel / "request.json", folder / (name + ".json"))


def changes(kind, production, variant):
    """Only generator-selected instrumentation may differ, with the original history."""
    old, new = tree(production), tree(variant)
    require(
        old.keys() == new.keys() and kind in ("pressure", "counts"),
        "changed diagnostic file set",
    )
    expected = {"app/src/main.rt"}
    if kind == "counts":
        expected.update(
            ("app/src/witnesses.rt", "bindings.json", "sources.json", "instance.json")
        )
        first, second = (read(p / "instance.json") for p in (production, variant))
        require(
            first["trace"] is False
            and second["trace"] is True
            and first["typed"] != second["typed"]
            and first | {"trace": True, "typed": second["typed"]} == second,
            "changed proof instance outside the counted prefix",
        )
    changed = {k for k in new if old[k] != new[k]}
    require(expected == changed, "unrelated change in diagnostic build")
    result = []
    for path in sorted(changed):
        result.extend(
            difflib.unified_diff(
                (production / path).read_text().splitlines(True),
                (variant / path).read_text().splitlines(True),
                "production/" + path,
                kind + "/" + path,
            )
        )
    return "".join(result)


def build(kind, root, bundle, fresh):
    area = WORK / kind
    folder = RECORD / kind
    generated = folder / "generated"
    generated.mkdir(parents=True)
    source = root / "source"
    result = call(
        folder,
        "generate",
        [
            WORK / "extension-inspect",
            "generate",
            kind,
            source,
            source,
            bundle / overlay.BASE,
            generated,
        ],
    )
    require(result == {"exit": 0, "diagnostics": []}, "variant diagnostics")
    (folder / "control.diff").write_text(changes(kind, fresh, generated))
    module = workspace(kind, folder, generated, bundle)
    for path in (".bazelversion", "MODULE.bazel.lock"):
        shutil.copyfile(REPO / path, module / path)
    (module / "MODULE.bazel").write_text(
        (REPO / "MODULE.bazel")
        .read_text()
        .replace('path = "upstream/rattle"', 'path = "../../upstream/rattle"')
    )
    lock = read(LIBRARY)
    bazel_sha, bazel_path = direct(WORK / "evidence/bazel.sha256").read_text().split()
    bazel = (WORK / bazel_path).resolve(strict=True)
    require(
        bazel.is_relative_to(WORK / "home/.cache/bazelisk") and sha(bazel) == bazel_sha,
        "unexpected Bazel",
    )
    [cache] = (WORK / "home/.cache/bazel").glob("_bazel_*/cache/repos/v1")
    write(
        folder / "request.json",
        {
            "workspace": str(module),
            "home": str(area / "home"),
            "evidence": str(folder / "link"),
            "compilerSha256": lock["compilerSha256"],
            "libraryLock": str(LIBRARY),
            "cacheArchiveSha256": lock["cacheSha256"],
            "name": "inventory",
            "inputs": str(folder / "inputs.json"),
            "tests": str(RECORD / "expected-tests.json"),
            "tools": {
                "kind": "prepared",
                "bazel": str(bazel),
                "bazelSha256": bazel_sha,
                "upstream": str(WORK / "upstream/rattle"),
                "repositoryCache": str(cache),
            },
        },
    )
    env = {"PROVEN_ENGINE_REQUEST": str(folder / "request.json")}
    write(folder / "engine.environment.json", env)
    success(
        run(
            WORK,
            folder,
            "engine",
            [WORK / "engine-tests", "--ignored", "--exact", DRIVER, "--nocapture"],
            seconds=2100,
            env=env,
        )
    )
    transcript = direct(folder / "engine.log").read_text()
    require(
        f"test {DRIVER} ..." in transcript
        and "test result: ok. 1 passed; 0 failed; 0 ignored;" in transcript,
        "missing authorized build invocation",
    )
    for path in (".bazelrc", "MODULE.bazel"):
        shutil.copyfile(module / path, folder / path)
    return audit(kind, folder, root, bundle, generated, module, folder / "link", True)
