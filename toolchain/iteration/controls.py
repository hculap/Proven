"""Materialize reviewed inputs only. No generator, model, proof action or publication."""

import re
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path[:0] = [str(REPO), str(REPO / "toolchain/install-checks")]
from common import direct, fresh, local, read, require, sha, tree, write

from toolchain.trials.channel import digest, public, write_once

PROOF = "proofs/Lib.antt"
FIXTURE = REPO / "toolchain/cli/hello-control.json"
VIEWS = ("baseline", "edited", "broken", "repair")
ENDPOINT = ("hello-edited", "hello", "hello-edited", "hello-edited")
DOMAIN = ("iteration-baseline", "iteration-edited", "iteration-repair", "iteration-repair")


def hole(text, name):
    marker = name + " known = "
    lines = text.splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines) if line.startswith(marker)]
    require(len(matches) == 1, "expected one independently selected proof clause")
    index = matches[0]
    require(lines[index].endswith("\n") and "?" not in lines[index], "unapproved proof preimage")
    lines[index] = marker + "?\n"
    return "".join(lines).encode()


def reviewed(folder, share, policies, names, goal):
    result = {}
    identity = None
    for view, key in zip(VIEWS, names, strict=True):
        name = f"reviews/{key}.json"
        require(name in policies, "absent installed policy " + name)
        policy = read(local(share, name))
        base = direct(local(share, policy["baseline"]), True)
        files = tree(base)
        subject = {"project": policy["project"], "publication": policy["publication"]}
        require(
            subject == (identity or subject)
            and policy["profile"] == "general-v1"
            and policy["writable"] == [PROOF]
            and not policy["b15"]
            and not policy["operator"]
            and PROOF in files
            and all(not set(Path(k).parts).intersection({".git", "out"}) for k in files),
            "different identity, permissions or prepared outputs",
        )
        identity = subject
        dst = fresh(folder / view)
        for rel in files:
            incoming = direct(local(base, rel))
            to = local(dst, rel)
            to.parent.mkdir(parents=True, exist_ok=True)
            require(incoming.stat().st_mode & 0o111 == 0, "executable in source fixtures")
            if view == "broken" and rel == PROOF:
                data = hole(incoming.read_text(), goal)
                files[rel] = digest(data)
                require(policy["approvedEdits"] == [{PROOF: files[rel]}], "unapproved failure")
                write_once(to, data)
            else:
                shutil.copyfile(incoming, to)
        require(files == tree(dst), "changed source snapshot")
        result[view] = {"files": files, "rules": name, "authoritySha256": None}
    require(result["baseline"] != result["edited"] != result["repair"], "missing observable edit")
    return {**identity, "snapshots": result}


def endpoint(folder, share, policies, fixture):
    item = reviewed(folder, share, policies, ENDPOINT, fixture["goal"])
    rows = item["snapshots"]
    original = rows["edited"]["files"]
    require(rows["baseline"] == rows["repair"], "unknown greeting baseline")
    require(original == tree(share / "templates/hello"), "different installed template")
    for group, before, after in (("edit", original, "baseline"), ("broken", rows["repair"]["files"], "broken")):
        changes = fixture[group]
        require(all(before[k] == change["before"] for k, change in changes.items()), "different edit preimage")
        expected = {**before, **{k: digest(v["text"].encode()) for k, v in changes.items()}}
        require(rows[after]["files"] == expected, "different Hello control")
    return item


def prepare(out, sdk, request, session, *, resident=False):
    pinned = request["sdk"]
    share = direct(sdk / "share", True)
    projects = read(share / "projects.json")
    require(
        projects["revision"] == pinned["identity"]["revision"] == request["source"]
        and projects["starter"] == "examples/hello"
        and re.fullmatch("gh-[1-9][0-9]*-1", session)
        and sha(FIXTURE) == pinned["fixtureSha256"],
        "wrong signed SDK, session or exercise",
    )
    folder = fresh(out / "controls")
    policies = projects["policies"]
    fixture = read(FIXTURE, pinned["fixtureSha256"])
    selected = {
        "endpoint": endpoint(fresh(folder / "endpoint"), share, policies, fixture),
        "domain": reviewed(fresh(folder / "domain"), share, policies, DOMAIN, fixture["goal"]),
    }
    plan = {
        "format": "proven.iteration.v1",
        "session": session,
        "revision": request["source"],
        "cliSha256": pinned["cliSha256"],
        "sdkLockSha256": pinned["sdkLockSha256"],
        "oracleSha256": request["oracleSha256"],
        "projects": selected,
    }
    if resident:
        plan["residentWatcher"] = True
    write_once(folder / "plan.json", public(plan))
    write(out / "controls.json", tree(folder))
    return sha(folder / "plan.json")
