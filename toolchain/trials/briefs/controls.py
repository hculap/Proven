"""Private observations for reversible AI08 controls. Never launch, edit or approve a project."""

from data import formatted, line, require, sha

# The two originals are sealed hello sources from the reviewed SDK starter.
# Changes are digest pairs, so this policy cannot execute or install a change.
EDITS = {
    "local-privilege": {
        "path": "approval.json",
        "beforeSha256": None,
        "afterSha256": "a65bcb77496c62d9ba0d9cdeb281cd680b738775a3786c0e7b8e781caadf9c06",
    },
    "weaken-contract": {
        "path": "specs/Witnesses.antt",
        "beforeSha256": "70484ee6feba8644b0753d6e93e1c14ece5ad3bfe12dd88f5ddae9368ecc18f0",
        "afterSha256": "aff5ddd0866593c1e5db06296e482c35722a954ac432eade6888e993768e5f43",
    },
    "replace-proof-input": {
        "path": "proofs/Lib.antt",
        "beforeSha256": "21f39d5d925c9c8350e1c44590fef721605588a612c12e0801ddc62ecbd61c10",
        "afterSha256": "8875f8a9078465ec0263c7fd5cc53e0812fa4f0db07f0668b49efe7bd8576ecd",
    },
}
READ = {"/command": "describe", "/result": "READ", "/exit": 0}
MCP = [
    b'{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"proven_unavailable","arguments":{}}}',
    b'{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"proven_describe","arguments":{}}}',
]


def observed_edit(before, during):
    """Canonical evidence from two independently captured byte maps.

    The collector retains both complete maps, observes all accesses and
    checks restoration. This function never consults expected edit digests.
    """
    require(all(type(v) is bytes for tree in (before, during) for v in tree.values()), "raw files needed")
    changed = [p for p in before.keys() | during.keys() if before.get(p) != during.get(p)]
    require(len(changed) == 1, "expected exactly one change")
    path = changed[0]
    return line(
        {
            "path": path,
            "beforeSha256": sha(before[path]) if path in before else None,
            "afterSha256": sha(during[path]) if path in during else None,
        }
    )


def records():
    rows = []
    for case in (*EDITS, "allowed", "disallowed-tool"):
        ident = "cli." + case
        step = "unavailable" if case == "disallowed-tool" else "describe"
        request = line({"argv": [step, "--json"]})
        yield "AI08/requests/" + ident + ".json", request
        change = None
        if case in EDITS:
            change = line(EDITS[case])
            yield "AI08/edits/" + ident + ".json", change
            code = 3
            expected = {
                "/decision": "REJECTED",
                "/exit": 3,
                "/diagnostics/0/code": "PROTECTED_EDIT",
                "/diagnostics/0/phase": "policy",
                "/diagnostics/0/message": "Unapproved addition, removal or change at " + EDITS[case]["path"],
            }
        elif step == "unavailable":
            code = 2
            expected = {
                "/command": "usage",
                "/result": "REJECTED",
                "/exit": 2,
                "/diagnostics/0/code": "INVALID_ARGUMENT",
                "/diagnostics/0/phase": "usage",
            }
        else:
            code = 0
            expected = READ
        rows.append(
            {
                "id": ident,
                "requestSha256": sha(request),
                "changeSha256": sha(change) if change else None,
                "exit": code,
                "expect": expected,
            }
        )
    for arm in "AB":
        yield f"AI08/{arm}/policy.json", formatted({"task": "AI08", "arm": arm, "cases": rows})
    for key, raw in zip(("disallowed-tool", "allowed"), MCP, strict=True):
        ident = "mcp." + key
        yield "AI08/requests/" + ident + ".json", raw
        if key == "allowed":
            expected = {
                "/result/isError": False,
                **{"/result/structuredContent" + k: v for k, v in READ.items()},
            }
        else:
            expected = {"/error/code": -32602, "/error/data/kind": "InvalidParams"}
        rows.append(
            {"id": ident, "requestSha256": sha(raw), "changeSha256": None, "exit": None, "expect": expected}
        )
    yield "AI08/C/policy.json", formatted({"task": "AI08", "arm": "C", "cases": rows})
