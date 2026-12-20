"""Observe independent stdio clients against production CLI and checker builds."""

import os
import shutil
import sys
import traceback
from pathlib import Path

REPO = Path(__file__).absolute().parents[2]
sys.path.insert(0, str(REPO))

from toolchain.cli.prepare import (
    WORK,
    prepare,
    put,
    read,
    require,
    sha,
    snapshot,
)
from toolchain.invoke import run, write
from toolchain.mcp import execution
from toolchain.mcp.plan import MODES, attach_history, compact, control

ROOT = WORK / "evidence/mcp"
CLIENTS = REPO / "tests/mcp"
NODE = WORK / "node"
VALIDATOR = WORK / "validator/bin/python"


def fixture(root, mode):
    project = "hello" if mode == "foreign" else "inventory"
    original = prepare(project, slot="mcp-" + mode)
    grant = Path(original["authority"])
    require(sha(grant) == original["sha256"], "changed issuing operator")
    plan = read(grant)
    app = Path(plan["application"])
    plan["mcp"] = MODES.get(mode, [])
    require(snapshot(app) == plan["reviewed"], "unrelated app")
    if mode == "read":
        # Exact pre-reviewed fault, the same controlled occurrence as M-EXACT.
        path = "bodies/reserve.rt"
        raw = (app / path).read_bytes()
        before = b"        let left = available - quantity;"
        require(raw.count(before) == 1, "wrong open-goal input")
        (app / path).write_bytes(raw.replace(before, b"        let left = available;"))
        changed = snapshot(app)
        require(
            set(changed) == set(plan["reviewed"])
            and [k for k in changed if changed[k] != plan["reviewed"][k]] == [path],
            "non-isolated fault",
        )
        plan["reviewed"] = changed
    issued = root / "operator.json"
    put(issued, compact(plan) + b"\n")
    env = {
        "PROVEN_AUTHORITY": str(issued), "PROVEN_AUTHORITY_SHA256": sha(issued),
        "PATH": "/usr/bin:/bin", "HOME": str(WORK / "home"), "LANG": "C.UTF-8", "TZ": "UTC",
    }
    cli = Path(original["executable"])
    require(sha(cli) == plan["cliSha256"], "CLI digest")
    return cli, app, plan, env


def invoke(root, args, setup, expected):
    cli, app, plan, env = setup
    name = args[0]
    target = root / (name + ".json")
    call = run(app, root, name, [cli, *args, "--json"], stdout=target, env=env, seconds=2200)
    doc = read(target)
    require(
        not call.timed_out and call.code == doc["exit"] == expected
        and sha(cli) == plan["cliSha256"], "unexpected command outcome " + name,
    )
    return doc["runId"]


def client(root, name, setup, path, mode):
    cli, app, plan, env = setup
    script = (
        [VALIDATOR, "-IB", CLIENTS / "modern.py"] if name == "modern" else
        [NODE, CLIENTS / "legacy.mjs"]
    )
    trace = root / (name + ".exec.log")
    command = [
        *script, "--cli", cli, "--app", app,
        "--plan", path, "--plan-sha256", sha(path), "--out", root / name,
    ]
    if mode == "execute":
        # A04 excludes a traced production server. The independently
        # observed wire launches and the measured CLI both require TracerPid 0.
        with execution.observe(cli, app, trace):
            completed = run(WORK, root, name, command, env=env, seconds=14100)
    else:
        command = [
            "/usr/bin/strace", "-f", "-qq", "-ttt", "-s", "512", "-o", trace,
            "-e", "trace=execve,execveat", "--", *command,
        ]
        completed = run(WORK, root, name, command, env=env, seconds=600)
    output = root / name / "session.json"
    if output.is_file():
        session = read(output)
        print(mode, name, session.get("status"), session.get("reason", ""), flush=True)
    require(not completed.timed_out and completed.code == 0, "client failure " + mode + "-" + name)
    require(read(output)["status"] == "PASS", "incomplete client")
    if mode == "execute":
        record = execution.validate(trace, read(output), cli, app, read(path), plan)
        write(root / (name + ".execution.json"), record)
    else:
        logs = trace.read_text()
        require(str(cli) in logs and "execve(" in logs, "no product launches observed")
    if mode in {"read", "deny"}:
        require(
            not any(x in logs for x in ('/bin/bazel"', '/build/rattle"', '/bin/inventory"')),
            "read control must not build or execute the candidate",
        )
    require(
        sha(cli) == plan["cliSha256"]
        and sha(Path(env["PROVEN_AUTHORITY"])) == env["PROVEN_AUTHORITY_SHA256"],
        "post-client identity mismatch",
    )
    observation = {"session": sha(output), "observer": sha(trace)}
    if mode == "execute":
        observation["execution"] = sha(root / (name + ".execution.json"))
    return observation


def exercise(root, mode):
    setup = fixture(root, mode)
    _, app, grant, _ = setup
    session = (ROOT.parent / "run-id").read_text().strip() + "-" + mode
    plan = control(grant, mode, session)
    if mode == "deny":
        foreign = ROOT / "foreign"
        foreign.mkdir()
        other = fixture(foreign, "foreign")
        main_id = invoke(root, ["openapi", "--check"], setup, 0)
        foreign_id = invoke(foreign, ["openapi", "--check"], other, 0)
        require(main_id and foreign_id and main_id != foreign_id, "missing distinct subjects")
        plan.update(runId=main_id, foreignRunId=foreign_id)
    if mode == "read":
        ident = invoke(root, ["prove", "--strict"], setup, 4)
        require(
            invoke(root, ["report", "--strict", "--run-id", ident], setup, 4) == ident,
            "strict failure lineage",
        )
        attach_history(plan, app, ident)
    pin = root / "plan.json"
    put(pin, compact(plan) + b"\n")
    clients = ["modern", "legacy"] if mode == "read" else ["modern"]
    results = {}
    for kind in clients:
        try:
            results[kind] = client(root, kind, setup, pin, mode)
        except Exception:
            (root / f"{kind}.failure.log").write_text(traceback.format_exc())
            traceback.print_exc()
    require(len(results) == len(clients), "incomplete observations " + mode)
    write(root / "results.json", dict(plan=sha(pin), clients=results, status="PASS"))


def collect():
    for mode in [*MODES, "foreign"]:
        area = WORK / "cli" / ("mcp-" + mode)
        if area.is_dir():
            area.chmod(0o700)
            root = ROOT / mode
            root.mkdir(exist_ok=True, parents=True)
            for item in ["work", "private", "authority.json", "authority.sha256"]:
                source = area / item
                if source.exists():
                    shutil.move(source, root / item)


def main():
    if sys.argv[1:] == ["collect"]:
        collect()
        return
    require(len(sys.argv) == 1 and Path.cwd() == WORK, "expected the isolated operator")
    os.umask(0o077)
    ROOT.mkdir()
    claimed = (WORK / "evidence/node.sha256").read_text().strip()
    require(claimed == sha(NODE) + "  node", "different Node client")
    passed = []
    for mode in MODES:
        folder = ROOT / mode
        folder.mkdir()
        try:
            exercise(folder, mode)
            passed.append(mode)
        except Exception:
            (folder / "failure.log").write_text(traceback.format_exc())
            traceback.print_exc()
    write(ROOT / "observations.json", dict(passed=passed, required=list(MODES)))
    require(passed == list(MODES), "one or more clients or controls failed")


if __name__ == "__main__":
    main()
