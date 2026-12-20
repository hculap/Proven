"""Import the reviewed signed SDK and exercise it off-network without user authority."""

import os
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[2]
sys.path[:0] = [str(HERE), str(HERE.parent), str(REPO)]
import probe
import ticket
from common import capture, direct, fresh, hosted, read, require, sha, write

from toolchain.cli.prepare import snapshot
from toolchain.trials import release_import as release

BASE = REPO / "out/installed-controls"
EVIDENCE = BASE / "evidence"
TRUSTED = BASE / "trusted"
STATE = BASE / "state"
CURATED = (
    "toolchain/install-checks/decision/probe.py",
    "toolchain/install-checks/decision/client.py",
    "toolchain/cli/prepare.py",
    "toolchain/decision_controls/subject.py",
    "tests/decision/loss.py",
    "tests/decision/mcp_call.py",
)


def views(checker, area, substitute):
    """Use directory bind mounts in disposable namespaces. Never edit the SDK."""
    expected = snapshot(checker)
    require(
        expected["program"] == probe.PIN["elf"]
        and expected["binding.json"] == probe.PIN["binding"],
        "wrong original checker",
    )
    require(
        sha(substitute) != probe.PIN["elf"]
        and os.access(substitute, os.X_OK)
        and substitute.read_bytes().startswith(b"\x7fELF"),
        "not a replacement ELF",
    )
    result = {}
    for mode in probe.DAMAGED:
        dest = fresh(area / mode)
        for key in expected.keys() - {"program"}:
            path = dest / key
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(checker / key, path)
            path.chmod((checker / key).stat().st_mode & 0o777)
        contents = expected.copy()
        if mode == "swapped":
            shutil.copyfile(substitute, dest / "program")
            (dest / "program").chmod(0o555)
            contents["program"] = sha(substitute)
        else:
            del contents["program"]
        require(snapshot(dest) == contents, "damaged more than the checker")
        result[mode] = contents
    require(snapshot(checker) == expected, "source changed during staging")
    return result


def stage(sdk, doc):
    state = fresh(STATE)
    fresh(state / "cache")
    fresh(fresh(state / "guest") / "home")
    fresh(state / "tmp").chmod(0o1777)
    root = fresh(TRUSTED)
    for name in CURATED:
        data = ticket.git("cat-file", "blob", doc["source"] + ":" + name)
        require(data == direct(REPO / name).read_bytes(), "different observer")
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o400)
    substitute = Path("/usr/bin/true")
    mounts = views(sdk / "share/checker", fresh(BASE / "views"), substitute)
    catalogue = {
        "cli": doc["sdk"]["cliSha256"],
        "lock": doc["sdk"]["sdkLockSha256"],
        "share": snapshot(sdk / "share"),
        "substitute": sha(substitute),
    }
    write(root / "catalogue.json", catalogue)
    write(EVIDENCE / "catalogue.json", catalogue)
    roster = {"views": mounts, "trusted": snapshot(root), "substitute": str(substitute)}
    write(EVIDENCE / "roster.json", roster)
    return roster, catalogue


def check_phase(name, folder, catalogue, seen):
    phase = read(folder / "phase.json")
    rows = phase["records"]
    expected = catalogue["share"].copy()
    if name == "missing":
        del expected["checker/program"]
    if name == "swapped":
        expected["checker/program"] = catalogue["substitute"]
    if name in probe.DAMAGED:
        for op in probe.client.PARSER:
            probe.client.parser_response(read(folder / op / "response.json"), op)
            direct(folder / op / "unchanged.json")
    require(
        phase["name"] == name
        and phase["view"]
        == read(folder / "view.json")
        == {
            "share": probe.key(expected),
            "checker": expected.get("checker/program"),
        }
        and [(r["application"], r["operation"], r["fault"]) for r in rows] == probe.ROUTE[name],
        "wrong phase, SDK view, missing call or different execution order",
    )
    for pos, row in enumerate(rows, 1):
        app, op, fault = row["application"], row["operation"], row["fault"]
        root = folder / f"{pos:02d}-{app}-{op}"
        require(row == read(root / "record.json"), "commands disagree")
        response = read(root / "response.json", row["responseSha256"])
        target = (
            (0, None)
            if not fault
            else ((3, "SDK_PIN") if name in probe.DAMAGED else (6, "CHECKER_REJECTED"))
        )
        require(
            target == (row["exit"], row["diagnostic"])
            and response["exit"] == row["exit"]
            and response["result"] == row["result"]
            and response["runId"] == row["run"]
            and response["decision"] == row["decision"]
            and (not fault or response["result"] == "REJECTED")
            and (not fault or response["diagnostics"][0]["code"] == row["diagnostic"]),
            "unrelated disposition",
        )
        ids = set(row["requests"])
        if fault and name not in probe.DAMAGED:
            lost = read(root / "lost.json")
            require(
                lost["request"] == row["lost"]
                and lost["stage"] == fault
                and row["lost"] not in ids,
                "missing or consumed lost decision",
            )
            ids.add(row["lost"])
        else:
            require(row["lost"] is None, "unexpected missing decision")
        require(
            bool(ids) == (name not in probe.DAMAGED) and seen.isdisjoint(ids),
            "no or repeated checker exchange",
        )
        seen.update(ids)
    return sha(folder / "phase.json")


def run(doc, worker):
    require(
        "GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ,
        "no host API credential during installation and observation",
    )
    sdk, manifest, before = release.install(doc, BASE, EVIDENCE)
    roster, catalogue = stage(sdk, doc)
    phases, seen = {}, set()
    try:
        for name in probe.PHASES:
            dest = fresh(EVIDENCE / name)
            capture(
                EVIDENCE,
                "guest-" + name,
                [
                    HERE / "guest.sh",
                    sdk,
                    TRUSTED,
                    STATE,
                    dest,
                    name,
                ],
                markers=True,
            )
            phases[name] = check_phase(name, dest, catalogue, seen)
    finally:
        after = release.package.inspect(sdk, manifest, EVIDENCE / "sdk.lock.json")
        write(EVIDENCE / "after.json", after)
        require(
            before == after
            and snapshot(TRUSTED) == roster["trusted"]
            and all(snapshot(BASE / "views" / k) == files for k, files in roster["views"].items()),
            "control bytes changed",
        )
    require(ticket.current() == doc, "controller changed")
    result = {
        "format": "proven.installed-observations.v1",
        "status": "OBSERVED",
        "scope": "installed starter and default read-only MCP policy",
        "worker": worker,
        "source": doc["source"],
        "sdkSha256": doc["sdkSha256"],
        "requestSha256": sha(EVIDENCE / "request.json"),
        "phases": phases,
        "distinctRequests": len(seen),
        "checker": probe.PIN,
    }
    write(EVIDENCE / "summary.json", result)


def main(action):
    worker = hosted()
    doc = ticket.current()
    if action == "fetch":
        write(EVIDENCE / "worker.json", worker)
        shutil.copyfile(REPO / ticket.POLICY, EVIDENCE / "request.json")
        release.fetch(doc, BASE, EVIDENCE)
    else:
        require(
            action == "run" and (EVIDENCE / "request.json").read_bytes() == ticket.public(doc),
            "unexpected action or changed admission",
        )
        run(doc, worker)


if __name__ == "__main__":
    os.umask(0o077)
    main(sys.argv[1])
