"""Reconstruct the required project, protected nodes, caller and command at every gate."""

import itertools
import tomllib

import proofs
from authorizations import (
    CHECKER,
    FIELDS,
    REPO,
    Review,
    actions,
    once,
    sequence,
    step,
    transcript,
)
from decision.audit import decode
from decision.audit import identity as ordered
from probes import require, sha
from subjects import PROOF, digest, direct, encode, identity, local, read, token


def struct(value):
    """The verifier hashes serialized structs with ordered fields and sorted maps."""
    return ordered(value, sort=False)


def nodes(fixture, view, trust):
    source = fixture.sources[view]
    base = fixture.root / view
    contract = tomllib.loads(direct(base, "api.toml").read_text())
    catalogue = read(direct(base, "policy/catalogue.json"))
    properties = catalogue["properties"]
    ops = decode(encode(read(direct(base, "policy/bindings.json"))["operations"]))
    require(
        catalogue["crateName"] == fixture.publication
        and properties.keys() == ops.keys() == set(contract["route"]) | {"openapi"}
        and len(ops) == 2
        and contract["openapi"] == "/openapi.json"
        and catalogue["wire"] == contract["wire"] == "general-v1",
        "different API, publication or contract closure",
    )
    routes = {}
    for operation in sorted(ops):
        route = contract["route"].get(
            operation, {"get": contract["openapi"], "access": "none"}
        )
        require(
            "get" in route and "post" not in route and route["access"] == "none",
            "unexpected endpoint input or state access",
        )
        routes[operation] = {
            "operationId": operation,
            "method": "GET",
            "template": route["get"],
            "access": "none",
            "symbol": fixture.publication + "::" + operation,
            "claims": sorted(properties[operation]),
            "binding": ops[operation],
        }
    dependencies = trust["specification"]
    edges = struct([list(routes.values()), dependencies])
    result = []
    for op, route in routes.items():
        fixed = {
            "operation": op,
            "arguments": identity(
                [route["template"], "GET", ops[op], source["api.toml"]]
            ),
            "edges": edges,
            "effects": identity(["none", ops[op]]),
        }
        result.append(
            {
                "key": "declaration/" + op,
                "role": "structural",
                "formula": identity(ops[op]),
                "target": route["symbol"],
                "source": source["api.toml"],
                **fixed,
            }
        )
        for shared in ("U01", "U02", "U03"):
            result.append(
                {
                    "key": f"dispatch/{op}/{shared}",
                    "role": "proof",
                    "target": "proven_dispatch",
                    "formula": struct([shared, route, dependencies]),
                    "source": fixture.bundle["framework/specs/Generality.antt"],
                    **fixed,
                }
            )
    expected = {(op, name) for op in properties for name in properties[op]}
    require(expected, "no checked application property")
    for item in fixture.claims[view]:
        op = item["operationId"]
        expected.remove((op, item["propertyId"]))
        key = item["source"]
        text = direct(fixture.documents_root, key).read_text()
        anchor = item["anchor"]
        require(
            text.count(anchor) == 1 and routes[op]["symbol"] == item["symbol"],
            "ambiguous protected property",
        )
        start = text.index(anchor)
        content = text[start:].split("\n\n", 1)[0]
        before = text[:start]
        after = before + content
        span = {
            "path": key,
            "line": before.count("\n") + 1,
            "column": len(before.rpartition("\n")[2]) + 1,
            "endLine": after.count("\n") + 1,
            "endColumn": len(after.rpartition("\n")[2]) + 1,
        }
        fields = (
            "operationId",
            "propertyId",
            "symbol",
            "clause",
            "scope",
            "source",
            "anchor",
            "explanation",
            "proof",
            "assumptions",
            "tests",
        )
        formula = struct(
            [
                {k: item[k] for k in fields},
                digest(content.rstrip().encode()),
                dependencies,
            ]
        )
        result.append(
            {
                "key": f"property/{op}/{item['propertyId']}",
                "role": "proof",
                "operation": op,
                "formula": formula,
                "target": item["symbol"],
                "arguments": identity(["GET", routes[op]["template"], ops[op]]),
                "edges": edges,
                "source": struct([key, fixture.bundle[key], span]),
                "effects": identity(["none", ops[op]]),
            }
        )
    require(not expected, "missing proof role")
    return result


class Installed(Review):
    def __init__(self, fixture, view):
        self.view = view
        self.name = fixture.name
        self.cli = fixture.cli
        self.lock = self.authority = fixture.lock
        self.upstream = proofs.PIN["cacheSha256"]
        self.revision = fixture.revision
        self.source = fixture.sources[view]
        self.bundle = bundle = dict(sorted(fixture.bundle.items()))
        rule = {
            "parents": [],
            "added": [],
            "approvedEdits": [],
            "operator": None,
            **fixture.rules[view],
        }
        require(set(rule) == set(FIELDS), "unreviewed policy field")
        rule = {k: rule[k] for k in FIELDS}
        self.settings = struct(
            [fixture.registry["image"], self.revision, rule, [], 10800]
        )
        library = sha(REPO / "toolchain/library.lock.json")
        self.before = {
            "toolchain/cli": self.cli,
            "toolchain/sdk.lock.json": self.lock,
            "toolchain/library.lock.json": library,
            "toolchain/acceptance.lock.json": sha(
                REPO / "toolchain/cycle/acceptance.lock.json"
            ),
            "toolchain/settings": self.settings,
            **{"project/" + k: v for k, v in self.source.items()},
            **{"authority/" + k: v for k, v in bundle.items()},
            "scope/generated-absent": digest(b"source only"),
        }
        self.classes = {
            "artifacts": "execute",
            "evidence": "execute",
            "service": "execute",
            "authority": "read",
            **{"source/" + k: "proof" if k == PROOF else "read" for k in self.source},
        }
        protected = {k: v for k, v in self.source.items() if k != PROOF}
        self.trust = {
            "project": self.name,
            "profile": "general-v1",
            "checker": CHECKER["binding"],
            "scheme": "standalone",
            "transport": "native",
            "overlay": "frozen",
            "policy": struct([rule, bundle]),
            "specification": identity([protected, bundle, []]),
            "permissions": identity([self.classes, []]),
            "roots": identity([self.cli, self.lock, library]),
        }
        self.nodes = nodes(fixture, view, self.trust)

    def scope(self, key):
        return {
            "run": token(key),
            "project": self.name,
            "profile": "general-v1",
            "revision": self.revision,
            "inputs": identity(self.before),
        }


def expected_stages(review, scope, observed, submission):
    if observed["command"] == "prove" and not observed["background"]:
        invocation = observed["invocation"]
        expected = [
            step(
                review,
                review.scope(scope["run"]),
                "prove",
                "Prove",
                "generate",
                invocation,
            ),
            step(review, scope, "prove", "Prove", "build", invocation),
        ]
        if not observed["exit"]:
            expected.append(
                step(
                    review,
                    scope,
                    "prove",
                    "Prove",
                    "publish-checked-program",
                    invocation,
                )
            )
        return expected
    return sequence(review, scope, observed, submission)


def approvals(run, review, scope, state, observed, seen):
    initial = review.scope(run.name)
    before = {
        k: v for k, v in state["inputs"].items() if not k.startswith("generated/")
    }
    before["scope/generated-absent"] = digest(b"source only")
    require(before == review.before, "unrelated source-only scope")
    job = observed["background"]
    submission = None
    refs = state["checkerReceipts"]
    if job:
        submission = read(
            direct(run, "background/submission.json"), job["submissionSha256"]
        )
        once(seen, token(submission["invocation"]))
        require(
            submission["inputs"] == job["inputsSha256"] == initial["inputs"]
            and submission["authorization"] == refs[0],
            "unrelated submission or initial authority",
        )
    expected = expected_stages(review, scope, observed, submission)
    rows = []
    folders = set()
    for rel, item in zip(refs, expected, strict=True):
        file = direct(run, rel)
        require(
            rel == f"acceptance/{file.parent.name}/receipt.json",
            "indirect acceptance reference",
        )
        rows.append(transcript(file.parent, review, item, seen, read(file)))
        folders.add(file.parent.name)
        if item["stage"] == "prove":
            require(rel == state["proof"]["receipt"], "wrong proof receipt")
    actions([{k: r[k] for k in expected[0]} for r in rows], expected, False)
    require(
        len(folders) == len(refs)
        and {p.name for p in local(run, "acceptance").iterdir()} == folders
        and (state["proof"] is not None) == (rows[-1]["stage"] == "prove")
        and all(
            a["timeMicros"] <= b["timeMicros"] for a, b in itertools.pairwise(rows)
        ),
        "repeated or disordered acceptance records",
    )
    return rows
