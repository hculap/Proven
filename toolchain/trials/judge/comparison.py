"""Form the frozen AI10 oracle input from two independently authenticated runs."""

from .records import (
    checksum,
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


def decision(run):
    """Project deterministic report decisions. Exclude times, run IDs and executable hashes."""
    report = run.report
    checks = report["checks"]
    fields = {
        "operation": "operationId",
        "id": "propertyId",
        "formula": "formulaSource",
        "digest": "clauseSha256",
        "proof": "proofStatus",
        "test": "testStatus",
    }
    names = "operation id symbol clause formula digest required dependencies scope proof test assumptions"
    return {
        "profile": run.scope["profile"],
        "scope": report["run"]["scope"],
        "status": report["run"]["status"],
        "project": run.scope["project"],
        "required": checks["required"],
        "operations": report["operations"],
        "contracts": [
            {key: claim[fields.get(key, key)] for key in names.split()}
            for claim in report["properties"]
        ],
        "tests": [[row["id"], row["status"]] for row in checks["tests"]],
        "mutations": [
            [
                item[key]
                for key in ("id", "kind", "status", "goal", "propertyId", "witness")
            ]
            for item in checks["mutations"]
        ],
        "type": report["build"]["typeStatus"],
        "safety": report["build"]["safetyStatus"],
        "requiredTests": checks["requiredTests"],
        "requiredMutations": checks["requiredMutations"],
    }


def copy_tree(root, name, run, workspace, sdk):
    """Preserve both independently measured trees even when they are byte-identical."""
    destination = root / name
    for area, original, files in (
        ("project", "source", run.source),
        ("generated", "generated", run.generated),
    ):
        for path, pin in files.items():
            dest = destination / area / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as writer:
                writer.write(direct(run.root / original / path).read_bytes())
            require(sha(dest) == pin, "changed deterministic file")
    values = decision(run)
    [test_status] = {case[1] for case in values["tests"]}
    write(destination / "claims.json", values)
    # publication() has required a consumed strict pass, all tests and each mandatory proof.
    write(
        destination / "decisions.json",
        {
            "proof": run.report["build"]["typeStatus"],
            "test": test_status,
            "accepted": values["status"] == "PASS",
        },
    )
    return {
        "runId": run.root.name,
        "workspace": token(workspace["workspace"]),
        "clean": workspace["clean"],
        "sdkSha256": sdk,
        "elfSha256": run.binding["seal"]["elf"],
    }


def prepare(request, active, reference, comparison, destination):
    cfg = exact(request["comparison"], "sha256 workspace clean reference elfDifference")
    old = exact(
        cfg["reference"],
        "workspace clean runId reportSha256 strictRecordSha256 elfSha256",
    )
    sdk = request["sdkLockSha256"]
    require(
        old["clean"] is True
        and cfg["clean"] is True
        and old["runId"] != active.root.name
        and old["workspace"] != cfg["workspace"]
        and old["strictRecordSha256"] != request["strictRecordSha256"]
        and token(old["workspace"])
        and token(cfg["workspace"]),
        "reused run, workspace or checker decision",
    )
    prior = publication(
        reference / token(old["runId"]),
        {**old, "openapiSha256": request["openapiSha256"]},
        sdk,
        active.scope["profile"],
        active.scope["project"],
    )
    require(
        prior.report["inputs"]["files"] == active.report["inputs"]["files"]
        and prior.scope["revision"] == active.scope["revision"]
        and encode(decision(prior)) == encode(decision(active)),
        "different authenticated input or deterministic decision",
    )
    different = old["elfSha256"] != request["elfSha256"]
    reason = cfg["elfDifference"]
    require(
        (type(reason) is str and reason.strip()) if different else reason is None,
        "inconsistent or unexplained executable difference",
    )
    expected = {
        "format": "proven.reproduction.v1",
        "original": prior.binding,
        "clean": active.binding,
        "generated": active.generated,
        "decision": decision(active),
        "differentExecutable": different,
    }
    require(
        encode(read(comparison, checksum(cfg["sha256"]))) == encode(expected),
        "wrong external reproduction record",
    )
    destination.mkdir(mode=0o700)
    write(
        destination / "comparison.json",
        {
            "task": request["task"],
            "runId": request["runId"],
            "reference": copy_tree(destination, "reference", prior, old, sdk),
            "candidate": copy_tree(destination, "candidate", active, cfg, sdk),
            "paths": {
                name: (
                    "generated/"
                    if name in ("ir", "openapi", "sources", "bindings")
                    else ""
                )
                + name
                + ".json"
                for name in (
                    "ir",
                    "openapi",
                    "sources",
                    "bindings",
                    "claims",
                    "decisions",
                )
            },
            "elfDifference": reason,
        },
    )
    write(
        destination / "index.json",
        {
            "schemaVersion": 1,
            "task": request["task"],
            "arm": request["arm"],
            "runId": request["runId"],
            "files": tree(destination),
        },
    )
    return sha(destination / "index.json")
