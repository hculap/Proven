"""Independent expectations for the protected MCP qualification guest."""

import hashlib
import json
from pathlib import Path

from toolchain.cli.prepare import read, require, sha

DEBIT = "518593784f271378c8ed320bdcf61cbe4173d897c922b77f399e786c8b1d2e26"
GOAL = "returns-then-id-eq1-clause-balance"
WRITABLE = ["bodies/get_inventory.rt", "bodies/reserve.rt", "proofs/Lib.antt"]
OPS = ["get_inventory", "health", "openapi", "reserve"]
MODES = {
    "deny": [],
    "interrupt": ["check"],
    "read": [],
    "execute": ["check", "prove", "test", "mutate"],
}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def compact(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def control(grant, mode, session):
    root = Path(grant["bundle"])
    rule = read(root / grant["rules"])
    require(
        rule["project"] == "inventory"
        and rule["profile"] == "base"
        and rule["writable"] == WRITABLE
        and not rule["b15"]
        and grant["mcp"] == MODES[mode],
        "unexpected project, profile, grant or write policy",
    )
    inputs = [
        rule["project"], rule["profile"], grant["reviewed"], grant["bundleFiles"],
        grant["revision"], grant["cliSha256"],
    ]
    doc = dict(
        schemaVersion=1, session=session, mode=mode, projectId=rule["project"],
        snapshot=digest(compact(inputs)), cliSha256=grant["cliSha256"],
        operations=OPS, writable=WRITABLE,
    )
    if mode == "execute":
        doc.update(only="reserve", proof="PROVED", suite="T04")
    if mode == "read":
        spec = (root / rule["baseline"] / "specs/Contract.antt").read_text()
        anchor = "abbrev pub Debit :"
        clause = spec[spec.index(anchor):].split("\n\n")[0].rstrip()
        require(spec.count(anchor) == 1 and digest(clause.encode()) == DEBIT, "reviewed V03 drift")
        doc.update(
            operationId="reserve", propertyId="V03", contractSha256=DEBIT,
            goal=GOAL, diagnosticCode="OPEN_GOAL", decision="REJECTED",
        )
    return doc


def attach_history(plan, app, run_id):
    report = app / "out" / run_id / "report.json"
    old = read(report)
    require(
        old["run"]["runId"] == run_id and old["run"]["status"] == plan["decision"],
        "wrong rejection identity",
    )
    indexes = [
        i for i,d in enumerate(old["diagnostics"])
        if d["exit"] == 4 and d["phase"] == "proof"
        and d["code"] == plan["diagnosticCode"]
        and all(d[k] == plan[k] for k in ("operationId", "propertyId", "goal"))
    ]
    require(len(indexes) == 1, "expected one exact balance obligation")
    plan.update(runId=run_id, index=indexes[0], reportSha256=sha(report))
