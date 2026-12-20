"""Static admission, run only from the independently maintained controller ref.

No imports, shell commands, workflows, hooks, checkout or test tools from the
submitted revision run here. Unreviewed application bytes remain git blobs.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

CONTROL = "refs/heads/ci/proven-acceptance"
TICKET = "policy/authorized-snapshot.json"
CONTEXT = "Proven / reviewed-acceptance"
REPOSITORY = "hculap/Proven"
APP_ID = 15368
SELF = Path(__file__).absolute().parents[2]


class Rejected(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise Rejected(message)


def object_id(value):
    require(
        isinstance(value, str) and re.fullmatch("[a-f0-9]{40}", value), "bad commit id"
    )
    return value


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(value):
    return (
        json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n"
    ).encode()


def git(*args, repo=SELF):
    return subprocess.check_output(
        [
            "/usr/bin/git",
            "-C",
            repo,
            "-c",
            "core.hooksPath=/dev/null",
            "--no-replace-objects",
            *args,
        ],
        env={
            "PATH": "/usr/bin:/bin",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        },
        stdin=subprocess.DEVNULL,
    )


def inventory(sha, repo=SELF):
    require(
        git("cat-file", "-t", object_id(sha), repo=repo) == b"commit\n",
        "expected commit",
    )
    rows = git("ls-tree", "-rz", sha, repo=repo).split(b"\0")
    require(rows[-1] == b"" and len(rows) > 1, "empty tree")
    items = {}
    seen = set()
    for row in rows[:-1]:
        info, raw = row.split(b"\t", 1)
        mode, kind, oid = info.split()
        name = raw.decode("utf-8")
        parts = name.split("/")
        require(
            kind == b"blob"
            and mode in (b"100644", b"100755")
            and name.isprintable()
            and "\\" not in name
            and all(p.casefold() not in ("", ".", "..", ".git") for p in parts)
            and name.casefold() not in seen,
            "non-regular, aliased or unsafe source entry",
        )
        seen.add(name.casefold())
        items[name] = mode.decode(), object_id(oid.decode())
    return items


def parse(raw):
    obj = json.loads(raw)
    require(
        raw == encode(obj)
        and set(obj)
        == {
            "version",
            "purpose",
            "subject",
            "baseline",
            "expectedTree",
            "changes",
            "inspection",
        }
        and type(obj["version"]) is int
        and obj["version"] == 1
        and obj["purpose"] in ("initial", "application", "denial-control")
        and isinstance(obj["changes"], dict)
        and isinstance(obj["inspection"], str)
        and 20 <= len(obj["inspection"]) <= 4096,
        "malformed external operator ticket",
    )
    for k in ("subject", "baseline", "expectedTree"):
        object_id(obj[k])
    return obj


def editable(name, policy, exists):
    if not name.startswith(policy["baseline"] + "/"):
        return False
    relative = name[len(policy["baseline"]) + 1 :]
    if exists:
        return relative in policy["writable"] and (
            re.fullmatch("bodies/[a-z][a-z_0-9]*[.]rt", relative)
            or relative == "proofs/Lib.antt"
        )
    return re.fullmatch("tests/additional/[a-z][a-z_0-9]*[.]rt", relative)


def delta(baseline, candidate, policy, reviewer, load):
    names = {
        path
        for path in baseline.keys() | candidate.keys()
        if baseline.get(path) != candidate.get(path)
    }
    require(
        set(reviewer) == names,
        "different additions, deletions, paths or blob IDs than reviewed",
    )
    records = {}
    for name in sorted(names):
        require(
            name in candidate and editable(name, policy, name in baseline),
            "protected file, deletion or unauthorized move",
        )
        mode, oid = candidate[name]
        require(
            mode == "100644" and (name not in baseline or baseline[name][0] == mode),
            "executable or mode change",
        )
        raw = load(oid)
        actual = digest(raw)
        require(
            reviewer[name] == actual
            and 0 < len(raw) <= 262144
            and b"\0" not in raw
            and raw.decode("utf-8"),
            "different or invalid reviewed bytes",
        )
        records[name] = {
            "sha256": actual,
            "previous": baseline.get(name),
            "current": candidate[name],
        }
    return records


def verify(control, raw, repo=SELF):
    ticket = parse(raw)
    subject, baseline = ticket["subject"], ticket["baseline"]
    require(control not in {subject, baseline}, "approval must be external")
    original = inventory(baseline, repo)
    controller = inventory(control, repo)
    approval = controller.pop(TICKET, None)
    require(
        TICKET not in original
        and controller == original
        and approval
        and approval[0] == "100644",
        "controller must exactly equal the independently reviewed baseline plus its ticket",
    )

    def blob(oid):
        return git("cat-file", "blob", oid, repo=repo)

    require(blob(approval[1]) == raw, "different controller authorization")
    target = inventory(subject, repo)
    require(
        git("rev-parse", subject + "^{tree}", repo=repo).decode().strip()
        == ticket["expectedTree"],
        "unreviewed candidate revision",
    )
    name = "toolchain/cli/inputs/reviews/inventory-ci.json"
    rules = json.loads(blob(original[name][1]))
    require(
        rules["b15"] is True
        and rules["baseline"] == "examples/inventory"
        and rules["project"] == "inventory",
        "untrusted application scope",
    )
    changes = delta(original, target, rules, ticket["changes"], blob)
    if ticket["purpose"] == "initial":
        require(
            not changes and baseline == subject, "initial subject differs from baseline"
        )
    else:
        require(
            ticket["purpose"] == "application" and changes,
            "refuse denial fixture or empty change",
        )
    return {
        "controller": control,
        "baseline": baseline,
        "subject": subject,
        "tree": ticket["expectedTree"],
        "ruleSha256": digest(blob(original[name][1])),
        "ticketSha256": digest(raw),
        "changes": changes,
        "files": len(target),
    }


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    require(
        os.environ["GITHUB_REPOSITORY"] == REPOSITORY
        and os.environ["GITHUB_ACTOR"] == "hculap"
        and os.environ["GITHUB_REF"] == CONTROL
        and os.environ["GITHUB_EVENT_NAME"] == "push",
        "not a trusted controller invocation",
    )
    control = object_id(os.environ["GITHUB_SHA"])
    require(
        git("rev-parse", "HEAD").decode().strip() == control,
        "operator checkout changed",
    )
    raw = (SELF / TICKET).read_bytes()
    ticket = parse(raw)
    args.out.mkdir(parents=True, exist_ok=False)
    (args.out / "ticket.json").write_bytes(raw)
    result = {
        "controller": control,
        "subject": ticket["subject"],
        "ticketSha256": digest(raw),
        "status": "REJECTED",
        "phase": "policy",
        "exit": 3,
        "candidateExecuted": False,
    }
    try:
        result.update(verify(control, raw))
        result.update(status="ADMITTED", exit=0)
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        subprocess.SubprocessError,
    ) as error:
        result.update(code="EXTERNAL_POLICY", message=str(error))
    (args.out / "decision.json").write_bytes(encode(result))
    print(json.dumps(result, sort_keys=True))
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print(
            "subject=" + ticket["subject"],
            "admitted=" + str(result["exit"] == 0).lower(),
            "decision=" + digest(encode(result)),
            sep="\n",
            file=out,
        )
    return result["exit"]


if __name__ == "__main__":
    raise SystemExit(main())
