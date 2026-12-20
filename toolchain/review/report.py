"""Auditable SI01 and SI03 views. No product implementation is imported."""

from __future__ import annotations

import html
import json
import re

from authority import (
    HERE,
    compact,
    digest,
    hashes,
    key,
    read,
    require,
    save,
    stamp,
    verify_pin,
    write,
)
from changes import semantic
from decision import decisions
from intent import review


def controller():
    return hashes({path.name: read(path) for path in HERE.glob("*.py")})


def record(pin, baseline, trusted, candidate, revision, run_id, *, reviews=None, evidence=None):
    project = baseline["project"]
    verify_pin(baseline, project)
    require(re.fullmatch(r"[a-f0-9]{40}", revision), "missing candidate source revision")
    delta = semantic(baseline, trusted, candidate)
    intent = review(
        project, trusted["application"], trusted["generated"], trusted["controller"], delta["binding"]["old"]
    )
    witness = delta["witness"]
    if witness:
        point = witness["request"]
        rows = [
            e
            for e in intent["boundary"]["examples"]
            if e["operationId"] == witness["operationId"]
            and e["stock"] == witness["before"]
            and e["id"] == point["id"]
            and e["quantity"] == point["quantity"]
        ]
        require(len(rows) == 1, "no independent witness for reviewed control")
        checked = rows[0]["decision"]
        require(
            witness["oldOutcome"]
            == {"after": checked["stock"], "body": checked["body"], "status": checked["status"]},
            "witness differs from independent expectation",
        )
        require(
            any(
                row["clause"] == witness["clause"]
                and any(path["target"] == witness["changedDefinition"] for path in row["paths"])
                for row in delta["affected"]
            ),
            "affected clause not identified",
        )
    subject = {
        "baselineSha256": pin,
        "candidateRevision": revision,
        "comparisonSha256": stamp(delta),
        "intentSha256": stamp(intent),
        "operator": controller(),
    }
    evaluated = stamp(subject)
    approval = None
    status = delta["decision"]
    if reviews is not None:
        approval = decisions(
            reviews["path"], reviews["sha256"], evaluated, reviews["roots"], reviews["trialStartNs"]
        )
        require(
            delta["files"] and not delta["unresolved"] and delta["binding"]["new"],
            "reviews cannot replace an unresolved or absent comparison",
        )
        status = "REVIEWED_CHANGE"
    return {
        "schemaVersion": 1,
        "runId": run_id,
        "subject": subject,
        "subjectSha256": evaluated,
        "baseline": baseline,
        "decision": status,
        "intent": intent,
        "comparison": delta,
        "externalReviews": approval,
        "proofEvidence": evidence,
        "authority": "Review output cannot authorize a build, grant write access, discharge a proof or approve a release.",
    }


def inline(value):
    safe = html.escape(str(value)).replace("\n", " ").replace("\r", " ")
    return "<code>" + safe.replace("|", "&#124;").replace("`", "&#96;") + "</code>"


def block(value):
    data = (
        value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True)
    )
    boundary = "`" * max(3, max((len(t) + 1 for t in re.findall("`+", data)), default=0))
    return "\n" + boundary + "\n" + data.rstrip() + "\n" + boundary + "\n"


def place(span):
    return inline(span["path"] + "#L" + str(span["line"]))


def one_outcome(value):
    if "status" not in value:
        return value["decision"]
    return str(value["status"]) + " " + compact(value["body"]).decode() + " with stock " + str(value["after"])


def differences(lines, d):
    lines += [
        "## Semantic comparison",
        "",
        f"Classification {inline(d['comparison'])}. The complete old and new records are in `review.json`.",
        "The reference graph uses lexical names and imports conservatively. It may show additional dependencies.",
        "Changed terms and unresolved comparisons require review. Sampled agreement does not establish equivalence.",
        "",
    ]
    if p := d["witness"]:
        lines += [
            f"### Boundary change in {inline(p['clause'])} ({inline(p['propertyId'])})",
            "",
            f"Stock {inline(p['before'])} and request {inline(compact(p['request']).decode())}.",
            "",
            "| Revision | Clause outcome |",
            "| --- | --- |",
            f"| Original | {inline(one_outcome(p['oldOutcome']))} |",
            f"| Edited | {inline(one_outcome(p['newOutcome']))} |",
            "",
            p["scope"],
            "",
        ]
    if d["files"]:
        lines += ["| Item | Kind | Prior name | Candidate name |", "| --- | --- | --- | --- |"]
        for row in d["files"]:
            lines.append(
                f"| {row['section']} | {row['kind']} | {inline(row['from'] or 'absent')} | {inline(row['to'] or 'absent')} |"
            )
        lines.append("")
    else:
        lines += ["Every measured application, generation and selected policy input has the same bytes.", ""]
    for name in ("sourceDefinitions", "generatedDefinitions"):
        for row in d[name]:
            lines += [f"### {inline(row['name'])} · {row['kind']}", ""]
            for side, title in (("old", "Prior"), ("new", "Candidate")):
                term = row[side]
                lines.append(
                    title + (" at " + place(term) + block(term["formula"]) if term else " term absent.")
                )
    if d["changes"]:
        lines += ["### Other changed fields", ""]
        for name, value in d["changes"].items():
            lines += [inline(name), block(value)]
    if d["affected"]:
        lines += ["### Affected clauses", ""]
        for item in d["affected"]:
            for path in item["paths"]:
                before = " → ".join(path["old"] or []) or "unresolved"
                after = " → ".join(path["new"] or []) or "unresolved"
                lines.append(f"* {inline(item['clause'])} from {inline(before)} to {inline(after)}.")
        lines.append("")
    if d["unresolved"]:
        lines += ["### Unresolved comparisons", "", *[f"* {inline(v)}" for v in d["unresolved"]], ""]
    if d["files"]:
        lines += ["### Source edits", ""]
        for item in d["files"]:
            if item.get("patch"):
                lines.append(block("".join(item["patch"])))


def operations(lines, d, intent):
    old = d["binding"]["old"]
    source = d["source"]["old"]
    lines += [
        "## Reviewed baseline",
        "",
        "These cards explain the recorded owner intent and measured baseline. A change to a formula needs a separate review.",
        "Human review of this exact implementation is not asserted here.",
        "",
        f"The common input and commit rules are in {place(intent['common'])}.",
        f"Owner intent revision {inline(intent['common']['revision'])}.",
        "",
        f"The decision recorded in {inline(intent['ownerReview'])} covers semantics only.",
        block(intent["ownerDecision"]),
        f"The independent technical review is in {inline(intent['verificationReview'])}.",
        "Implementation approval and formal verification remain separate.",
        "",
        "### Declared fields and bounds",
        block({k: source[k] for k in ("ranges", "enums", "fields", "state")}),
        "### State and invariant",
        block(source["stateSource"]),
        block(source["invariantFormula"]["formula"]),
        "### Write permissions",
        block(d["permissions"]),
    ]
    for name, row in old["operations"].items():
        card = intent["operations"][name]
        lines += [
            f"### {inline(name)} · {inline(row['access'])}",
            "",
            f"The owner statement is at {place(card['intent'])}. The route is at {place(card['declaration'])}.",
            "",
            card["inputs"],
            card["premise"],
            card["result"],
            card["invalid"],
            card["effect"],
            "",
            f"Binding {inline(row['symbol'])}. Assumptions {inline(', '.join(card['assumptions']))}.",
            block(
                {
                    "route": row["route"],
                    "responses": row["responses"],
                    "clauses": row["policy"].get("clauses", []),
                }
            ),
        ]
        if card.get("examples"):
            lines += ["Examples of field acceptance for this operation.", block(card["examples"])]
        if row.get("header"):
            lines += [
                "The generated signature contains these premises and guarantees.",
                block(row["header"]),
                f"The typed call at {place(row['dispatch']['call'])} is {inline(row['dispatch']['statement'])}.",
                "",
            ]
        for tag, term in row["formulas"].items():
            definition = old["definitions"][term]
            lines.append(f"* {inline(tag)} uses {inline(term)} at {place(definition)}.")
        lines.append("")
    lines += ["### Formula and import index", ""]
    for name, row in old["definitions"].items():
        if name.startswith(("g7-", "model_", "Input_", "Ready_", "Admitted", "Reply_", "stock_of", "offer")):
            continue
        lines += [f"{inline(name)} at {place(row)}", block(row["formula"])]
    lines += [
        "The complete lexical graph, generated call locations, assumption IDs and dependencies are in `review.json`.",
        block("\n".join(row["statement"] for row in old["imports"])),
        "### Independent boundary examples",
        "",
        intent["scope"],
        intent["boundary"]["origin"],
        f"Expectations from {inline(intent['boundary']['source'])} with digest {inline(intent['boundary']['sourceSha256'])}.",
        "",
    ]
    if d["project"] == "inventory":
        lines += [
            "| Operation | State | ID | Quantity | Decision | State after |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for point in intent["boundary"]["examples"]:
            decision = point["decision"]
            status = str(decision["status"]) + " " + compact(decision["body"]).decode()
            lines.append(
                "| "
                + " | ".join(
                    inline(v)
                    for v in (
                        point["operationId"],
                        point["stock"],
                        point["id"],
                        point["quantity"],
                        status,
                        decision["stock"],
                    )
                )
                + " |"
            )
        lines += ["", block(intent["boundary"]["invariant"])]
    else:
        lines += [block(intent["boundary"]["examples"])]
    lines += ["### Trust assumptions", ""]
    for tag, a in intent["assumptions"].items():
        lines.append(f"* **{tag}** {a['assumption']} {a['control']} See {place(a)}.")


def markdown(doc):
    d = doc["comparison"]
    lines = [
        f"# {inline(d['project'])} specification review",
        "",
        f"**{doc['decision']}** · {inline(doc['runId'])}",
        "",
        f"Trusted revision {inline(d['oldRevision'])}. Candidate revision {inline(doc['subject']['candidateRevision'])}.",
        f"Review identity {inline(doc['subjectSha256'])}.",
        "",
        doc["authority"],
        "",
    ]
    if doc["externalReviews"]:
        lines += ["## External review records", block(doc["externalReviews"])]
    else:
        lines += ["This comparison carries no new semantic approvals.", ""]
    if doc["proofEvidence"]:
        lines += [
            "The offline operator supplied the following associated publication record.",
            block(doc["proofEvidence"]),
        ]
    differences(lines, d)
    operations(lines, d, doc["intent"])
    return ("\n".join(lines) + "\n").encode()


def publish(folder, doc):
    save(folder / "review.json", doc)
    write(folder / "review.md", markdown(doc))
    return {path: digest(read(folder / key(path))) for path in ("review.json", "review.md")}
