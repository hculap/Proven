"""Read the human tables in document order. Every cell has a distinct JSON source."""

import json
import re
from urllib.parse import quote

from files import relative, require


def escaped(value):
    entities = {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
    controls = {"\0": "\\0", "\n": "\\n", "\t": "\\t", "\r": "\\r"}
    result = []
    for i, char in enumerate(value):
        if char in entities:
            result.append(entities[char])
        elif char in "|\u0060[]*#~@:\\" or (not i and char in "+-"):
            result.append(f"&#{ord(char)};")
        elif re.fullmatch(r"[\x00-\x1f\x7f-\x9f\u2028-\u202e\u2066-\u2069]", char):
            result.append(controls.get(char, "\\u{%x}" % ord(char)))
        else:
            result.append(char)
    return "".join(result)


def cell(value):
    if value is None:
        return "Unavailable"
    if isinstance(value, str):
        return escaped(value)
    if isinstance(value, list) and all(isinstance(s, str) for s in value):
        return ", ".join(map(escaped, value)) or ("—" if not value else "")
    return escaped(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")))


class Page:
    """Parse the closed report-v1 Markdown layout without rendering or opening URLs."""

    def __init__(self, raw):
        text = raw.decode("utf-8")
        require(text.endswith("\n") and "\r" not in text, "Markdown line endings")
        self.lines = text[:-1].split("\n")
        self.position = 0
        self.links = set()
        self.rows = 0

    def line(self, expected):
        self.position += 1
        require(self.position <= len(self.lines) and self.lines[self.position - 1] == expected,
                f"Markdown mismatch at line {self.position}")

    def space(self, *lines):
        self.line("")
        for line in lines:
            self.line(line)

    def row(self, *values):
        self.line("| " + " | ".join(values) + " |")
        self.rows += 1

    def table(self, title, labels):
        if title:
            self.space("## " + title)
        self.space("| " + labels + " |", "| " + " | ".join(["---"] * len(labels.split("|"))) + " |")

    def link(self, path, title=None):
        if path is None:
            return cell(None)
        self.links.add(relative(path))
        url = quote(path, safe="/").replace("~", "%7E")
        return f"[{title or escaped(path)}](./{url})"

    def record(self, item, fields):
        values = []
        for field in fields.split():
            if field == "evidence" and isinstance(item[field], list):
                values.append(", ".join(self.link(k) for k in item[field]) or "—")
            elif field in {"evidence", "diff", "logRef"}:
                values.append(self.link(item[field]))
            elif field == "proofFile" and item["automatic"]:
                values.append("Automatic")
            else:
                values.append(cell(item[field]))
        self.row(*values)

    def listings(self, title, labels, items, fields):
        self.table(title, labels)
        for item in items:
            self.record(item, fields)

    def header(self, report):
        r, c, data = report["run"], report["checks"], report["inputs"]
        self.line("# Proven guarantee report")
        self.space(f'**{r["status"]}** · {cell(r["profile"])} · {r["scope"]}')
        self.space(cell(r["reason"]))
        self.table("Run", "Field | Observation")
        for label, field in (
            ("Run ID", "runId"), ("Schema version", "schemaVersion"), ("Invocation", "invocationId"),
            ("Revision", "commit"), ("Transport", "transport"), ("Target", "target"),
        ):
            self.row(label, cell(r[field]))
        self.row("Original PRD outcome", c["original"])
        self.row("Expanded public outcome", c["expanded"])
        self.row("Input SHA-256", cell(data["sha256"]))
        self.row("After SHA-256", cell(data["afterSha256"]))
        self.row("Decision receipt", self.link(c["checkerReceipt"]))
        self.space(" · ".join(self.link(k, label) for k, label in (
            ("report.json", "Full report"), ("inputs.json", "Input maps"), ("diagnostics.jsonl", "Diagnostics")
        )))
        if bridge := c["bridge"]:
            self.space("Transport exception  " + " · ".join((
                cell(bridge["reason"]), self.link(bridge["nativeFailure"]), self.link(bridge["cleanRepeatFailure"])
            )))
        if r["linkedRuns"]:
            self.listings("Related runs", "Role | Run ID | Report SHA-256 | Evidence",
                          r["linkedRuns"], "kind runId reportSha256 evidence")
        self.space("## Boundaries")
        for item in c["limitations"]:
            self.space("- " + cell(item))
        self.space("A type or safety verdict covers its stated scope. A passing test records "
                   "an observation. An open proof does not establish a counterexample.")

    def errors(self, ds, inline):
        self.space("## Diagnostics")
        for number, item in enumerate(ds):
            self.space(f'### {number} · {cell(item["phase"])} · {cell(item["severity"])} · '
                       f'{cell(item["code"])} · exit {item["exit"]}')
            self.space(cell(item["message"]))
            self.space(cell(item["suggestedAction"]))
            self.table(None, "Field | Observation")
            for label, field in (
                ("Operation", "operationId"), ("Property", "propertyId"), ("Goal", "goal"),
                ("Source", "sourceSpan"), ("Generated", "generatedSpan"), ("Expected clause", "expectedClause"),
                ("Facts", "facts"), ("Permitted edits", "permittedEdits"),
                ("Protected dependencies", "protectedDependencies"),
            ):
                self.row(label, cell(item[field]))
            self.row("Raw log", self.link(item["logRef"]))
        if inline is not None:
            self.space("### Captured diagnostic log")
            self.space(cell(inline))

    def claims(self, report):
        props = report["properties"]
        self.listings("Operations", "ID | Method | Template | Symbol | Access | Model | Calls | Claims | Assumptions | Tests",
                      report["operations"], "operationId method template symbol access modelRef callSites properties assumptions tests")
        self.listings("Guarantees", "Property | Proof | Test | Operation | Scope | Required | Clause | Reason | Evidence",
                      props, "propertyId proofStatus testStatus operationId scope required clause reason evidence")
        self.listings("Claim bindings",
                      "Property | Operation | Symbol | Formula | Clause SHA-256 | Dependencies | Action | Proof | Assumptions",
                      props, "propertyId operationId symbol formulaSource clauseSha256 dependencies actionId proofFile assumptions")
        machine = [p for p in props if any(p[k] is not None for k in ("dialect", "operatorSemantics", "checkedBody"))]
        if machine:
            self.listings("Machine operations", "Property | Dialect | Semantics | Checked body",
                          machine, "propertyId dialect operatorSemantics checkedBody")
        self.table("Required sets", "Category | IDs")
        for label, field in (
            ("Required", "required"), ("Present", "present"), ("Missing", "missing"),
            ("Unexpected", "unexpected"), ("Expected tests", "requiredTests"), ("Expected mutations", "requiredMutations"),
        ):
            self.row(label, cell(report["checks"][field]))

    def checks(self, c):
        self.listings("Tests", "ID | Status | Application SHA-256 | Instrumented SHA-256 | Reason | Evidence",
                      c["tests"], "id status executedSha256 probeSha256 reason evidence")
        self.listings("Mutations and controls", "ID | Kind | Status | Property | Goal | Witness | Diff | Reason | Evidence",
                      c["mutations"], "id kind status propertyId goal witness diff reason evidence")
        self.listings("Assumptions", "ID | Owner | Revision | Scope | Control | Rationale",
                      c["assumptions"], "id owner revision scope control rationale")
        for label, field in (("Release gates", "gates"), ("Additional requirements", "additions")):
            self.table(label, "ID | Status | Reason | Evidence")
            for key, entry in sorted(c[field].items()):
                self.record({"id": key, **entry}, "id status reason evidence")
        self.listings("Specification and distribution reviews",
                      "ID | Status | Kind | Reviewer or operator | Revision | Run | Command | Evidence | Gap",
                      c["reviews"], "id status kind reviewer revision runId command evidence gap")

    def build(self, b, run):
        self.table("Build", "Field | Observation")
        for label, field in (
            ("Type verdict", "typeStatus"), ("Safety verdict", "safetyStatus"), ("Reason", "reason"),
            ("Labels", "labels"), ("Exit", "exit"), ("Verdict SHA-256", "verdictSha256"),
            ("Published SHA-256", "publishedSha256"), ("Executed SHA-256", "executedSha256"),
            ("Declared axioms", "axioms"), ("Exclusions", "exclusions"),
        ):
            self.row(label, cell(b[field]))
        self.record({"name": "Evidence", "evidence": b["evidence"]}, "name evidence")
        self.listings("Executed actions", "Action | Target | Mnemonic | Exit | Inputs SHA-256 | Outputs | Log",
                      b["actions"], "id target mnemonic exit inputsSha256 outputs logRef")
        self.table("Toolchain", "Tool | Version or identity")
        tools = run["toolchain"]
        for key in ("Rattle", "AnTT", "Bazel", "Generator", "Image"):
            self.row(key, cell(tools[key.lower()] or None))
        for field in ("versions", "digests"):
            for name, value in sorted(tools[field].items()):
                self.row(cell(name), cell(value))
        self.table("Measurements", "Measure | Observation")
        for label, key in (
            ("Bootstrap ms", "bootstrapMs"), ("Full proof ms", "fullProofMs"), ("Single-function recheck ms", "recheckMs"),
            ("Elapsed ms", "elapsedMs"), ("Queue ms", "queueMs"), ("Peak KiB", "peakKib")
        ):
            self.row(label, cell(run["timings"][key]))

    def compare(self, report):
        self.header(report)
        c = report["checks"]
        if report["diagnostics"] or c["inlineLog"] is not None:
            self.errors(report["diagnostics"], c["inlineLog"])
        self.claims(report)
        self.checks(c)
        self.build(report["build"], report["run"])
        require(self.position == len(self.lines), "extra Markdown text")
        return self.links
