"""Index explicit external findings for a release review. No votes, grants or submission."""

import argparse
import html
import os
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain.trials.channel import canonical, identity, public, write_once
from toolchain.trials.judge.records import (
    checksum,
    decode,
    digest,
    direct,
    exact,
    read,
    require,
    tree,
)

from . import dossier, iteration, queue, sources

VIEWS = ("catalogue.md", "catalogue.json")
EXPERIMENT = ("G7 interface", "G7 profile", "G7 binding", "G7 trial")
ASSUMPTIONS = tuple(f"A{i:02}" for i in range(1, 7))


def detail(scope):
    pairs = dict.fromkeys(ASSUMPTIONS, "F15")
    if scope == "public":
        pairs.update(dict.fromkeys(EXPERIMENT, "G7"))
    return pairs


def safe(name):
    require(
        isinstance(name, str)
        and len(name) < 1000
        and all(
            re.fullmatch(r"[a-zA-Z0-9._-]{1,160}", x) and x not in (".", "..")
            for x in name.split("/")
        )
        and name.endswith((".txt", ".json", ".md"))
        and name not in VIEWS,
        "unsafe, reserved or ambiguous support reference",
    )


def plain(value):
    # Keep reviewed commands and explanations as literal text in GitHub Markdown.
    require(
        value.isprintable(),
        "a finding field must fit one line",
    )
    return re.sub(
        r"[\x60*_\[\]\\|~#!>]",
        lambda match: f"&#{ord(match[0])};",
        html.escape(value, quote=False),
    )


def code(value):
    return "<code>" + plain(value) + "</code>"


def render(doc):
    text = [
        "# External evidence catalogue",
        "",
        "These are the reviewer's findings for the "
        + doc["scope"]
        + " scope before the release decision. The signed distribution, formal proofs, "
        "executed tests and human judgments have distinct scopes. The release checker "
        "makes the decision recorded in the parent report.",
        "",
        (
            "The [machine view](./catalogue.json) includes the same records. The review "
            "also covers the six trust disclosures under F15 and the separate replay under T14. "
            "Public reviews include the four parts of G7."
        ),
        "",
        "Audit SHA-256 " + code(doc["auditSha256"]),
        "",
        "## Original captures",
        "",
        (
            "Use each acquisition to reconstruct the corresponding original run under its "
            "own out directory and run ID. The embedded base report is an archival copy "
            "whose raw evidence remains in the original run."
        ),
        "",
    ]
    for role, subject in sorted(doc["acquisitions"].items()):
        path = subject["acquisition"]
        text.append(
            f"* [{role}](./{path}) {code(subject['runId'])} in {code(subject['workspace'])}. "
            f"Report SHA-256 {code(subject['reportSha256'])}. "
            f"Files SHA-256 {code(subject['filesSha256'])}."
        )
    text.extend(iteration.lines(doc, code))
    if "developer" in doc:
        row = doc["developer"]
        text.extend(
            [
                "",
                "## Developer workflow",
                "",
                "The [separate decision](./developer/eligibility.json) is "
                + code(row["developerWorkflow"])
                + " for revision "
                + code(row["revision"])
                + ".",
                "Reviewer "
                + code(row["reviewer"])
                + " examined the [four suites](./developer/observations.json)"
                + " under the [owner requirement](./developer/requirement.md).",
                "The [review](./developer/review.json) has SHA-256 "
                + code(row["reviewSha256"])
                + ". G9 carries the reviewed evidence. This finding alone cannot authorize release.",
            ]
        )
    text.extend(["", "## Criterion findings", ""])
    for key, row in sorted(doc["findings"].items()):
        parent = doc["alsoCoveredBy"].get(key)
        text.extend(
            [
                "### " + key + (" (" + parent + ")" if parent else ""),
                "",
                (
                    f"**{row['status']}** · {code(row['reviewer'])} · {code(row['revision'])} · "
                    f"{code(row['runId'])}"
                ),
                "",
                "Finding — " + plain(row["reason"]),
                "",
            ]
        )
        for label, field in (("Commands", "command"), ("Locations", "locations")):
            text.append(f"* {label} " + ", ".join(map(code, row[field])))
        text.append("* Open gaps " + (", ".join(map(code, row["gaps"])) or "None"))
        for path, pin in sorted(row["evidence"].items()):
            text.append(f"* [{path}](./{path}) SHA-256 {code(pin)}")
        text.append("")
    return ("\n".join(text)).encode()


def prepare(findings, audit, ticket, support):
    """Build a reviewable proposal only from already judged records and their inputs."""
    exact(findings, "format scope auditSha256 records")
    scope = findings["scope"]
    primary = dossier.roster(scope)
    links = detail(scope)
    rows = ticket["roles"]
    records = findings["records"]
    require(
        findings["format"] == "proven.external.findings.v1"
        and audit["mode"] == ticket["mode"] == "audit"
        and audit["status"] == "PASS"
        and audit["checkerSha256"] == sources.BINDING
        and audit["operatorSha256"] == ticket["operator"]["operatorSha256"]
        and findings["auditSha256"] == identity(audit)
        and set(rows) == set(sources.ROLES)
        and type(records) is dict
        and set(records) == set(primary) | set(links),
        "wrong audit, scope or criterion roster",
    )
    inputs, grants = queue.subjects(audit, rows)
    auto = {k.removeprefix("support/"): v.encode() for k, v in grants.items()}
    materials = {}
    seen = set()
    for name in sorted(records):
        row = records[name]
        dossier.validate(row, name, rows)
        require(not any(c in row["reason"] for c in "\x00\r\n"), "invalid rationale")
        role = dossier.TRIALS.get(name)
        if role:
            require(
                inputs[role]["acquisition"] in row["evidence"],
                "missing trial acquisition",
            )
        for path, pin in row["evidence"].items():
            safe(path)
            raw = auto.get(path, support.get(path))
            require(
                raw and digest(raw) == checksum(pin),
                f"missing or changed evidence for {name}",
            )
            seen.add(path)
    require(
        not set(support) & set(auto) and set(support) | set(auto) == seen,
        "unreferenced support or missing acquisition",
    )
    catalogue = {
        "format": "proven.release.catalogue.v1",
        "scope": scope,
        "auditSha256": identity(audit),
        "findings": records,
        "acquisitions": inputs,
        "alsoCoveredBy": {**links, "T14-replay": "T14"},
        **iteration.projection(support),
    }
    if scope == "public":
        from . import development

        if development.OFFER in support:
            catalogue["developer"] = development.summary(support[development.OFFER])
    # The catalogue commits to the original findings. Only the transport
    # copies carry references to this catalogue, avoiding a cyclic hash.
    views = {"catalogue.json": public(catalogue), "catalogue.md": render(catalogue)}
    for path, data in {**support, **views}.items():
        value = data.decode()
        require(
            0 < len(data) <= 1024**2 and "\r" not in value and "\0" not in value,
            "invalid support file",
        )
        if path.endswith(".json"):
            decode(data)
        materials["support/" + path] = value
    refs = {k: digest(v) for k, v in views.items()}
    for key in primary:
        value = records[key]
        evidence = value["evidence"].copy()
        if key == "G6":
            evidence.update(refs)
        for child, parent in links.items():
            if parent == key:
                evidence.update(records[child]["evidence"])
        materials["records/" + key + ".json"] = canonical(
            {**value, "evidence": evidence}
        ).decode()
    public(materials)
    return materials


def snapshot(folder):
    pins = tree(direct(folder, True))
    result = {}
    for key, pin in pins.items():
        safe(key)
        data = direct(folder / key).read_bytes()
        require(digest(data) == pin, "changed support")
        result[key] = data
    require(tree(folder) == pins, "support changed during read")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("findings", "audit"):
        parser.add_argument(
            "--" + name, nargs=2, metavar=("FILE", "SHA256"), required=True
        )
    parser.add_argument("--support", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    audit = read(Path(args.audit[0]), args.audit[1])
    require(identity(audit) == args.audit[1], "noncanonical audit")
    ticket = queue.receipt(audit)
    queue.validate(ticket)
    findings = read(Path(args.findings[0]), args.findings[1])
    require(identity(findings) == args.findings[1], "noncanonical findings")
    files = prepare(findings, audit, ticket, snapshot(args.support))
    from . import development

    development.confirm(ticket, audit, files, assembled=False, scope=findings["scope"])
    direct(args.out.parent, True)
    args.out.mkdir(mode=0o700)
    for path, data in files.items():
        write_once(args.out / path, data.encode())
    pins = {k: digest(v.encode()) for k, v in files.items()}
    require(tree(args.out) == pins, "altered review proposal")
    print("Proposed files", len(pins), "index SHA-256", identity(pins))


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, KeyError, ValueError, TypeError) as error:
        sys.exit(f"Review catalogue refused. {error}")
