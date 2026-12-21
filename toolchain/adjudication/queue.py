"""Create a reviewed control commit. Never push, sign, grant access or decide a criterion."""

import argparse
import os
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).absolute().parents[2]))
    __package__ = "toolchain.adjudication"

from toolchain import artifacts
from toolchain.ci.admission import git, inventory, object_id
from toolchain.ci.ticket import overlay
from toolchain.trials.channel import (
    canonical,
    digest,
    identity,
    public,
    require,
    write_once,
)
from toolchain.trials.judge.records import (
    checksum,
    decode,
    direct,
    exact,
    read,
    sha,
    tree,
)

from . import sources as s
from .transport import PACKAGE


def pinned(pair):
    return read(Path(pair[0]), checksum(pair[1]))


def documents(pair):
    folder, pin = Path(pair[0]), checksum(pair[1])
    direct(folder, True)
    require(sha(folder / "docket.json") == pin, "unreviewed docket")
    files = {k: (folder / k).read_text(encoding="utf-8") for k in tree(folder)}
    require(
        all((folder / k).read_bytes() == text.encode() for k, text in files.items()),
        "unexpected newline encoding",
    )
    return {"sha256": pin, "files": files}


def committed(control):
    raw = git("cat-file", "blob", object_id(control) + ":" + s.POLICY)
    doc = decode(raw)
    require(raw == public(doc), "noncanonical queue")
    return doc


def ticket(control, doc):
    return {"control": control, "sha256": identity(doc), "assignment": doc}


def reference(pair):
    value = pinned(pair)
    require(identity(value) == pair[1], "noncanonical prior acquisition")
    return value


def receipt(auth):
    exact(
        auth,
        "format source mode control ticketSha256 origin status operatorSha256 checkerSha256 stateSha256 inventories comparisons outputSha256",
    )
    host = exact(
        auth["origin"],
        "run control ref workflow attempt job artifact archiveSha256 manifestSha256 conclusion started completed url",
    )
    require(
        auth["format"] == "proven.adjudication.acquisition.v1"
        and auth["checkerSha256"] == s.BINDING
        and host["control"] == auth["control"]
        and host["ref"] == "refs/heads/" + s.BRANCH
        and host["workflow"] == s.WORKFLOW
        and s.positive(host["attempt"]) == 1
        and s.positive(host["job"])
        and s.positive(host["run"])
        and host["url"]
        == f"https://github.com/{artifacts.REPO}/actions/runs/{host['run']}/job/{host['job']}"
        and all(re.fullmatch(r"[0-9T:.-]+Z", host[k]) for k in ("started", "completed"))
        and (auth["status"], host["conclusion"])
        in (("PASS", "success"), ("DENIED", "failure")),
        "untrusted prior receipt",
    )
    s.artifact(host["artifact"], PACKAGE)
    for pin in (
        host["manifestSha256"],
        host["archiveSha256"],
        auth["operatorSha256"],
        auth["ticketSha256"],
        auth["stateSha256"],
        auth["outputSha256"],
    ):
        checksum(pin)
    ctrl = object_id(auth["control"])
    doc = committed(ctrl)
    check_commit(ctrl, doc)
    require(
        auth["ticketSha256"] == identity(ticket(ctrl, doc))
        and auth["mode"] == doc["mode"]
        and auth["source"] == doc["source"],
        "receipt for a different control",
    )
    expected = set() if doc["mode"] == "build" else set(s.ROLES)
    require(
        set(auth["inventories"]) == expected
        and set(auth["comparisons"]) <= {"reproduction", "replay"},
        "unexpected output roles",
    )
    for role in ("inventories", "comparisons"):
        for value in auth[role].values():
            checksum(value)
    if doc["mode"] == "audit" and auth["status"] == "PASS":
        require(
            set(auth["comparisons"]) == {"reproduction", "replay"},
            "missing replay comparisons",
        )
    elif doc["mode"] != "audit":
        require(auth["comparisons"] == {}, "unrelated comparisons")
    return doc


def subjects(audit, rows):
    """Public acquisition records are fixed BEFORE the independent reviewer authors the docket."""
    require(
        len(set(audit["inventories"].values())) == len(s.ROLES), "reused run inventory"
    )
    inputs, support = {}, {}
    for role, row in rows.items():
        name = f"acquisition/{role}.json"
        files = checksum(audit["inventories"][role])
        acquisition = {
            "format": "proven.release.acquisition.v1",
            "role": role,
            "descriptor": row,
            "auditSha256": identity(audit),
            "host": audit["origin"],
            "operatorSha256": audit["operatorSha256"],
            "checkerSha256": audit["checkerSha256"],
            "filesSha256": files,
        }
        support["support/" + name] = public(acquisition).decode()
        inputs[role] = {
            "filesSha256": files,
            "reportSha256": row["reportSha256"],
            "recordSha256": row["recordSha256"],
            "runId": row["runId"],
            "workspace": f"gh-{row['run']}-1-job-{row['job']}",
            "acquisition": name,
            "acquisitionSha256": identity(acquisition),
        }
    return inputs, support


def check_docket(doc):
    payload = exact(doc["docket"], "sha256 files")
    files = payload["files"]
    public(payload)
    for k, text in files.items():
        require(
            len(k) <= 1024
            and all(
                re.fullmatch(r"[a-zA-Z0-9._-]{1,160}", x) and x not in (".", "..")
                for x in k.split("/")
            )
            and k.endswith((".txt", ".json", ".md"))
            and 0 < len(text.encode()) <= 1024**2
            and "\0" not in text
            and "\r" not in text,
            "expected bounded public text records only",
        )
        if k.endswith(".json"):
            decode(text.encode())
    raw = files["docket.json"].encode()
    review = exact(
        decode(raw),
        "format scope controller reviewer inputs records bootstrapMs recheckMs differences checkerSha256 operatorSha256",
    )
    inputs, support = subjects(doc["audit"], doc["roles"])
    require(
        canonical(review) == raw
        and digest(raw) == checksum(payload["sha256"])
        and review["format"] == "proven.release.docket.v1"
        and review["scope"] == doc["mode"]
        and review["controller"] == doc["roles"]["base"]["commit"]
        and review["operatorSha256"] == doc["operator"]["operatorSha256"]
        and review["checkerSha256"] == s.BINDING
        and canonical(review["inputs"]) == canonical(inputs)
        and all(files[k] == v for k, v in support.items()),
        "incomplete or mixed release docket",
    )
    required = {"docket.json", *support}
    for key, pin in review["records"].items():
        name = f"records/{key}.json"
        data = files[name].encode()
        record = exact(
            decode(data),
            "id status reviewer reason revision runId command locations evidence gaps",
        )
        require(
            re.fullmatch("[a-zA-Z0-9-]+", key)
            and digest(data) == checksum(pin)
            and record["id"] == key
            and canonical(record) == data,
            "changed criterion record",
        )
        required.add(name)
        for rel, pin in record["evidence"].items():
            ref = "support/" + rel
            require(digest(files[ref].encode()) == checksum(pin), "support changed")
            required.add(ref)
    require(required == files.keys(), "unexpected files in public dossier")


def check_commit(control, doc):
    base = object_id(doc["source"])
    parents = ([object_id(doc["previous"])] if doc["previous"] else []) + [base]
    require(
        git("show", "-s", "--format=%P", object_id(control)).decode().split() == parents
        and git("diff", "--no-renames", "--name-status", base, control)
        == ("A\t" + s.POLICY + "\n").encode()
        and canonical(committed(control)) == canonical(doc),
        "unreviewed overlay or branch parent",
    )


def validate(doc):
    exact(
        doc,
        "format source previous mode workflowSha256 checkerLockSha256 operator audit roles prior docket",
    )
    public(doc)
    mode = doc["mode"]
    require(
        doc["format"] == "proven.adjudication.ticket.v1"
        and mode in ("build", "audit", *s.RELEASE)
        and doc["workflowSha256"] == sha(s.REPO / s.WORKFLOW)
        and doc["checkerLockSha256"] == sha(s.LOCK)
        and doc["previous"] != doc["source"],
        "unknown operator, checker or mode",
    )
    prev, prior = doc["previous"], doc["prior"]
    if prev:
        parent = committed(prev)
        check_commit(prev, parent)
        if parent["mode"] in s.RELEASE:
            require(
                canonical(receipt(prior)) == canonical(parent)
                and prior["control"] == prev,
                "previous checker store missing",
            )
        else:
            require(
                canonical(prior) == canonical(parent["prior"]),
                "checker store rollback",
            )
    else:
        require(mode == "build" and prior is None, "expected initial build")
    op = doc["operator"]
    if mode == "build":
        require(not doc["roles"] and op is None, "build must be independent")
    else:
        s.roster(doc["roles"])
        receipt(op)
        require(
            op["status"] == "PASS"
            and op["mode"] == "build"
            and op["source"] == doc["source"],
            "wrong build",
        )
    if mode in s.RELEASE:
        audit = doc["audit"]
        original = receipt(audit)
        require(
            audit["status"] == "PASS"
            and audit["mode"] == "audit"
            and audit["source"] == doc["source"]
            and audit["operatorSha256"] == op["operatorSha256"]
            and canonical(original["operator"]) == canonical(op)
            and canonical(original["roles"]) == canonical(doc["roles"]),
            "unrelated audit",
        )
        check_docket(doc)
        if mode == "public":
            from . import development

            development.confirm(original, audit, doc["docket"]["files"], assembled=True)
    else:
        require(
            doc["docket"] is None and doc["audit"] is None, "unexpected release records"
        )


def local(source):
    require(
        git("rev-parse", "HEAD").decode().strip() == object_id(source)
        and s.POLICY not in inventory(source)
        and not git("status", "--porcelain", "--untracked-files=all"),
        "use an isolated clean checkout of the reviewed source",
    )


def prepare(args):
    local(args.source)
    mode = args.mode
    prior = reference(args.prior) if args.prior else None
    if not prior and args.previous:
        prior = committed(args.previous)["prior"]
    audit = reference(args.audit) if mode in s.RELEASE else None
    rows = {}
    if audit:
        rows = receipt(audit)["roles"]
    elif mode == "audit":
        for pair in args.row:
            row = pinned(pair)
            require(
                row["role"] not in rows and identity(row) == pair[1],
                "duplicate or changed role",
            )
            rows[row["role"]] = row
    doc = {
        "format": "proven.adjudication.ticket.v1",
        "source": args.source,
        "previous": args.previous,
        "mode": mode,
        "workflowSha256": sha(s.REPO / s.WORKFLOW),
        "checkerLockSha256": sha(s.LOCK),
        "operator": reference(args.operator) if mode != "build" else None,
        "audit": audit,
        "roles": rows,
        "prior": prior,
        "docket": documents(args.docket) if audit else None,
    }
    validate(doc)
    tip = overlay(
        args.source,
        s.POLICY,
        canonical(doc),
        "ci: request isolated adjudication " + mode,
        args.previous or args.source,
    )
    check_commit(tip, doc)
    return ticket(tip, doc)


def current():
    env = os.environ
    ctrl = git("rev-parse", "HEAD").decode().strip()
    require(
        env["GITHUB_REPOSITORY"] == artifacts.REPO
        and env["GITHUB_REPOSITORY_ID"] == "1503483368"
        and env["GITHUB_REF"] == "refs/heads/" + s.BRANCH
        and env["GITHUB_EVENT_NAME"] == "push"
        and env["GITHUB_SHA"] == ctrl
        and env["GITHUB_RUN_ATTEMPT"] == "1"
        and env["GITHUB_ACTOR"] == env["GITHUB_TRIGGERING_ACTOR"] == "hculap"
        and env["GITHUB_ACTOR_ID"] == "2321124"
        and env["RUNNER_ENVIRONMENT"] == "github-hosted"
        and env["RUNNER_ARCH"] == "X64"
        and os.uname().machine == "x86_64"
        and not git("status", "--porcelain", "--untracked-files=all"),
        "wrong host, ref, actor or dirty control",
    )
    doc = committed(ctrl)
    check_commit(ctrl, doc)
    validate(doc)
    return ticket(ctrl, doc)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="mode", required=True)
    for mode in ("build", "descriptor", "audit", *s.RELEASE):
        p = actions.add_parser(mode, allow_abbrev=False)
        p.add_argument("--out", type=Path, required=True)
        if mode == "descriptor":
            p.add_argument("--role", choices=s.ROLES, required=True)
            p.add_argument("--measurement", nargs=2, required=True)
            p.add_argument("--run-id", required=True)
            p.add_argument("--report-sha256", required=True)
            p.add_argument("--record-sha256", required=True)
            p.add_argument("--job", type=int, required=True)
            p.add_argument("--snapshot")
            continue
        p.add_argument("--source", required=True)
        p.add_argument("--previous", required=mode != "build")
        p.add_argument("--prior", nargs=2)
        if mode != "build":
            p.add_argument("--operator", nargs=2, required=True)
        if mode == "audit":
            p.add_argument("--row", action="append", nargs=2, required=True)
        if mode in s.RELEASE:
            p.add_argument("--audit", nargs=2, required=True)
            p.add_argument("--docket", nargs=2, required=True)
    args = parser.parse_args()
    direct(args.out.parent, True)
    require(
        not args.out.exists() and not args.out.is_symlink(), "expected fresh output"
    )
    value = s.descriptor(args) if args.mode == "descriptor" else prepare(args)
    write_once(args.out, public(value))
    print(value["control"], identity(value))


if __name__ == "__main__":
    main()
