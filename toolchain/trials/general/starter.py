"""Import an unchanged installed singleton with its existing independent controls.

This prepares a technical review request. It cannot authorize the benchmark.
No code from the supplied directory is imported or run.
"""

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sealed import (
    digest,
    encode,
    file,
    need,
    parse,
    path,
    pin,
    pins,
    separate,
    sub,
    token,
    tree,
    write,
)


def definitions(installed, locked, project):
    # The reviewed SDK starter and original metadata already exist. Keep the
    # original bytes, except for the relocated supplementary clause path.
    namespace = token(project)
    inputs = pins(installed)
    entries = locked["entries"]
    need(
        all(
            entries["share/" + k] == {"kind": "file", "sha256": v, "executable": False}
            for k, v in inputs.items()
        ),
        "changed installed data",
    )
    policies = sub(installed, "reviews/")
    need(len(policies) == 1, "select one reviewed installed profile")
    rule = parse(next(iter(policies.values())))
    base = rule["baseline"] + "/"
    app = sub(installed, base)
    expected = {
        k[len("share/" + base) :]: v["sha256"]
        for k, v in entries.items()
        if k.startswith("share/" + base) and v["kind"] == "file"
    }
    need(expected and expected == pins(app), "partial starter input")
    policies = parse(app["policy/bindings.json"])["operations"]
    literals = [op for op, record in policies.items() if record["kind"] == "constant"]
    need(len(literals) == 1 and len(policies) == 2, "expected an unchanged singleton")
    op = literals[0]
    unit = parse(app["policy/unit.json"])
    need(len(unit) == 1, "expected one application suite")
    catalogue = parse(installed[rule["claims"]])
    need(len(catalogue["properties"]) == 1, "singleton property")
    item = catalogue["properties"][0]
    original = item["source"]
    need(original.startswith("clauses/") and item["operationId"] == op, "unrelated original clause")
    relocated = f"clauses/{namespace}.txt"
    item["source"] = relocated
    witness = {"file": "specs/Witnesses.antt", "anchor": "pub witnesses : Coverage"}
    material = {
        "format": "proven.judging.map.v1",
        "sourceFiles": pins(app),
        "unitSha256": digest(app["tests/caller.rt"]),
        "initial": witness,
        "operations": {
            op: {
                "operationId": op,
                "units": next(iter(unit.values())),
                "decisions": {"success": witness},
            }
        },
    }
    text = (
        "# Unchanged starter for independent review\n\n"
        f"The application comes from the authenticated SDK path `share/{rule['baseline']}`. "
        f"The original reference is `share/{rule['reference']}`. "
        f"The clause at `share/{original}` is copied byte for byte to `{relocated}` "
        "to preserve the installed policy namespace. Its catalogue points to the new location. "
        "The standalone HTTP roster comes from the independently frozen oracle. "
        "Check the actual witness and unit assertion against the approved intent, then compare the imported controls. "
        "This mapping supplies no approval and no evidence that the measured participant succeeded.\n"
    )
    return {
        "mapping.json": encode(material),
        "claims.json": encode(catalogue),
        "reference.json": installed[rule["reference"]],
        "mutations.json": installed[rule["mutations"]],
        relocated: installed[original],
        "review.md": text.encode(),
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("input", "lock", "out"):
        cli.add_argument("--" + name, required=True, type=path)
    cli.add_argument("--lock-sha256", required=True, type=pin)
    cli.add_argument("--project", required=True, type=token)
    args = cli.parse_args()
    separate(args.input, args.lock, args.out)
    lock = file(args.lock, 128 << 20)
    need(digest(lock) == args.lock_sha256, "wrong SDK lock digest")
    package = definitions(tree(args.input), parse(lock), args.project)
    write(args.out, package)
    print("UNREVIEWED", digest(encode(pins(package))))
