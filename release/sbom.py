"""Generate a CycloneDX 1.6 distribution inventory from pinned component records."""

import json
import re
import tomllib
from pathlib import PurePosixPath

NOTICE = "share/notices/"
UPSTREAM = NOTICE + "upstream/"
REPOS = "lib/repos/content_addressable/sha256/"
BCR_LICENSE = "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
BCR_TERMS = NOTICE + "repository/notices/" + BCR_LICENSE
BCR_SOURCE = (
    "https://github.com/bazelbuild/bazel-central-registry/blob/"
    "caf9df1bb904a995c0ebb09ce8314ce4ca69cc63/LICENSE"
)


def registry_terms(row, notices):
    """Only for the registry files themselves. Archives keep their own terms."""
    location = row["origin"]
    prefix = r"https://bcr\.bazel\.build/"
    module = r"modules/(?!\.)[A-Za-z0-9._-]+/(?!\.)[A-Za-z0-9._+-]+/"
    paths = {
        "registry": (r"bazel_registry\.json", module + r"(?:MODULE\.bazel|source\.json)"),
        "patch": (module + r"patches/module_dot_bazel_version\.patch",),
    }
    if not any(re.fullmatch(prefix + suffix, location) for suffix in paths.get(row["kind"], ())):
        raise ValueError(f"unreviewed registry file {location}")
    if notices.get(BCR_TERMS) != BCR_LICENSE:
        raise ValueError("missing or changed Bazel Central Registry license")
    return [BCR_TERMS]


def projections(entries):
    notices, locks = {}, {}
    for path, entry in entries.items():
        if entry["kind"] != "file":
            continue
        if path.startswith(NOTICE) or path in {"LICENSE", "NOTICE"}:
            notices[path] = entry["sha256"]
        if (
            path.startswith("share/locks/")
            or path.endswith((".lock", ".lock.json"))
            and path != "sdk.lock.json"
        ):
            locks[path] = entry["sha256"]
    return notices, locks


def repository_name(row):
    source = row["origin"]
    kind = row["kind"]
    if kind == "registry" and source == "https://bcr.bazel.build/bazel_registry.json":
        return "bazel_registry.json", "sha256:" + row["sha256"]
    if kind in {"registry", "patch"}:
        module, version, path = source.split("/modules/", 1)[1].split("/", 2)
        return f"{module}/{path}", version
    if kind == "archive":
        name, release = source.split("/releases/download/")
        return name.rsplit("/", 1)[-1], release.split("/", 1)[0].removeprefix("v")
    if kind == "crate":
        if "@" in source:
            return source.rsplit("@", 1)
        match = re.fullmatch(r"(.+)-(\d+\.\d+\.\d+)", row["rootEntries"][0])
        if match:
            return match.groups()
    if kind == "rust":
        name = row["rootEntries"][0].removesuffix("-x86_64-unknown-linux-gnu")
        package, version = name.rsplit("-", 1)
        if version == "nightly":
            version += "-" + source.rsplit("/", 2)[1]
        return package, version
    raise ValueError(f"unrecognized repository input {source}")


def document(root, entries, origin, compatibility, runtime, starter):
    notices, _ = projections(entries)
    components = {}

    def add(ref, kind, name, version, *, path=None, sha256=None, terms=None, license_name=None, source=None):
        if ref in components or not name or not version:
            raise ValueError(f"duplicate or incomplete component {ref}")
        properties = []
        component = {"bom-ref": ref, "type": kind, "name": name, "version": version, "properties": properties}
        components[ref] = component
        if path:
            properties.append({"name": "proven:path", "value": path})
            entry = entries[path]
            if entry["kind"] == "file":
                if sha256 and sha256 != entry["sha256"]:
                    raise ValueError(f"changed component {path}")
                sha256 = entry["sha256"]
            elif entry["kind"] != "directory":
                raise ValueError(f"indirect component {path}")
        if sha256:
            component["hashes"] = [{"alg": "SHA-256", "content": sha256}]
        if source:
            properties.append({"name": "proven:origin", "value": source})
        if terms is not None:
            if not terms:
                raise ValueError(f"missing component notices for {ref}")
            for item in sorted(terms):
                if item not in notices:
                    raise ValueError(f"missing notice {item}")
                properties.append({"name": "proven:notice", "value": item})
            component["licenses"] = [{"license": {"name": license_name or "Included terms in " + min(terms)}}]

    def originals(group):
        return [file for file in notices if file.startswith(UPSTREAM + group + "/")]

    def archive_terms(row, prefix):
        result = []
        for term in row["notices"]:
            file = NOTICE + prefix + term["sha256"]
            if notices.get(file) != term["sha256"]:
                raise ValueError(f"changed notice {file}")
            result.append(file)
        return result

    version, revision = origin["version"], origin["rattleRevision"]
    own = ["LICENSE", "NOTICE"]
    add("cli", "application", "Proven CLI", version, path="bin/proven", terms=own, license_name="MIT")
    add("runtime", "library", "Proven runtime", version, path=runtime, terms=own, license_name="MIT")
    add("starter", "data", "Hello starter", version, path=starter, terms=own, license_name="MIT")
    # The retained component-only preflight predates full assembly. Release
    # assembly unconditionally requires every path below before issuing a bill.
    if "share/projects.json" in entries:
        add("operator", "application", "Proven review operator", version,
            path="bin/proven-prepare", terms=own, license_name="MIT")
        checker = json.loads((root / "share/locks/acceptance.lock.json").read_bytes())
        cache = json.loads((root / "share/locks/library.lock.json").read_bytes())
        add("checker", "application", "Proven acceptance checker", version,
            path="share/checker/program", terms=own + [UPSTREAM + "README.md"], source=checker["commit"])
        add("checker-evidence", "data", "Checker publication binding", version,
            path="share/checker/binding.json", terms=own, source=checker["runId"])
        add("framework", "library", "Proven framework theorems", version,
            path="share/framework/specs/Generality.antt", terms=own, license_name="MIT")
        add("registry", "data", "Reviewed project registry", version,
            path="share/projects.json", terms=own, license_name="MIT")
        add("upstream-cache", "data", "Upstream-only proof cache inventory", revision,
            path="share/locks/cache.json", terms=originals("rattle") + originals("antt"),
            source="sha256:" + cache["cacheSha256"])
        add("notices", "file", "Upstream notices", revision,
            path=NOTICE + "notices.tar.gz", terms=[UPSTREAM + "README.md"])
    add(
        "rattle",
        "application",
        "Rattle",
        revision,
        path="lib/upstream/rattle/build/rattle",
        terms=originals("rattle") + originals("toolchain") + [UPSTREAM + "README.md"],
        source=revision,
    )
    add(
        "antt",
        "library",
        "AnTT",
        revision,
        path="lib/upstream/antt",
        terms=originals("antt"),
        source=revision,
    )
    add(
        "x86-model",
        "library",
        "x86-model",
        revision,
        path="lib/upstream/x86-model",
        terms=originals("x86-model"),
    )
    add(
        "bazel",
        "application",
        "Bazel",
        compatibility["bazel"],
        path="bin/bazel",
        terms=[NOTICE + "bazel-license.txt"],
    )
    add("zig", "application", "Zig", compatibility["zig"], path="lib/zig/zig", terms=[NOTICE + "Zig.LICENSE"])
    add(
        "llvm",
        "application",
        "LLVM tools",
        compatibility["llvm"],
        path="lib/llvm",
        terms=[NOTICE + "LLVM.LICENSE"],
        source=compatibility["rust"],
    )
    add(
        "rust-stdlib", "library", "Rust standard library", compatibility["rust"], terms=originals("toolchain")
    )
    add(
        "musl",
        "library",
        "musl",
        "1.2.5",
        terms=[UPSTREAM + "rattle/bootstrap/LICENSE-MUSL", UPSTREAM + "README.md"],
    )

    # This upstream table separately identifies the libraries linked into
    # the accepted compiler. The Bazel cache contains other versions too.
    readme = (root / UPSTREAM / "README.md").read_text()
    if "1.2.5, which is linked" not in readme:
        raise ValueError("review the compiler's musl notice before updating")
    linked = re.findall(r"^\| ([\w-]+) \| (\d+\.\d+\.\d+) \| ([^|]+) \|$", readme, re.MULTILINE)
    units = {path.split("/")[4] for path in originals("crates")}
    if not units or units != {f"{name}-{v}" for name, v, _ in linked}:
        raise ValueError("compiler crate notices disagree with component table")
    for name, v, terms in linked:
        add(
            f"compiler-crate:{name}@{v}",
            "library",
            name,
            v,
            license_name=terms,
            terms=originals(f"crates/{name}-{v}"),
        )

    crates = json.loads((root / NOTICE / "rust/crates.json").read_bytes())
    cargo = tomllib.loads((root / "share/locks/Cargo.lock").read_text())["package"]
    expected = {(c["name"], c["version"], c["checksum"], c["source"]) for c in cargo if "source" in c}
    found = {(c["name"], c["version"], c["sha256"], c["source"]) for c in crates["packages"]}
    if (
        expected != found
        or not expected
        or crates["cargoLockSha256"] != origin["cargoLockSha256"]
        or [(c["name"], c["version"]) for c in cargo if "source" not in c] != [("proven", version)]
    ):
        raise ValueError("CLI dependency or version mismatch")
    for package in crates["packages"]:
        name, v = package["name"], package["version"]
        add(
            f"cli-crate:{name}@{v}",
            "library",
            name,
            v,
            sha256=package["sha256"],
            source=package["source"],
            terms=archive_terms(package, "rust/texts/"),
            license_name=package["license"],
        )

    records = json.loads((root / NOTICE / "repository/repository-inputs.json").read_bytes())
    cas = {PurePosixPath(p).parent.name for p in entries if p.startswith(REPOS) and p.endswith("/file")}
    if not cas or cas != {row["sha256"] for row in records}:
        raise ValueError("unaccounted offline repository inputs")
    for row in records:
        name, v = repository_name(row)
        digest = row["sha256"]
        metadata = row["kind"] in {"registry", "patch"}
        add(
            "repository:" + digest,
            "file" if metadata else "library",
            name,
            v,
            path=REPOS + digest + "/file",
            sha256=digest,
            source=row["origin"],
            terms=registry_terms(row, notices) if metadata else archive_terms(row, "repository/notices/"),
        )
        if metadata:
            components["repository:" + digest]["licenses"] = [
                {"license": {"id": "Apache-2.0", "url": BCR_SOURCE}}
            ]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "bom-ref": "sdk",
                "type": "application",
                "name": "Proven SDK",
                "version": version,
                "properties": [{"name": "proven:sourceRevision", "value": origin["sourceRevision"]}],
            }
        },
        "components": [components[k] for k in sorted(components)],
    }
