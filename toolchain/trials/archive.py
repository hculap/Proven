"""Verify the hosted observation, private measurement and relayed evidence independently.

This admission verifies provenance, transport, budgets and artifact identity only.
It cannot award an application, formal proof, or benchmark verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).absolute().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
from toolchain import artifacts
from toolchain.cycle.measurement import tracked
from toolchain.m0 import library
from toolchain.trials import warm
from toolchain.trials.channel import (
    OID,
    PIN,
    TRIAL,
    canonical,
    decode,
    identity,
    require,
    write_once,
)
from toolchain.trials.disclosure import view
from toolchain.trials.limits import method
from toolchain.trials.score import preparation


def read(path):
    raw = path.read_bytes()
    doc = decode(raw)
    require(canonical(doc) == raw, "noncanonical record " + str(path))
    return doc


def t13_receipt(path, expected):
    """Verify the original bytes sealed by the T13 issuer, outside the compact channel."""
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, "different T13 receipt digest")
    doc = decode(raw)
    require(
        type(doc) is dict
        and doc.get("format") == "proven.t13.receipt.v1"
        and raw
        == json.dumps(
            doc, sort_keys=True, indent=2, allow_nan=False, ensure_ascii=False
        ).encode()
        + b"\n",
        "noncanonical T13 receipt",
    )
    return doc


def files(folder):
    result = {}
    for path in sorted(folder.rglob("*")):
        require(
            not path.is_symlink() and (path.is_dir() or path.is_file()),
            "indirect archive content",
        )
        if path.is_file():
            result[path.relative_to(folder).as_posix()] = artifacts.digest(path)
    return result


def entries(raw):
    out = {}
    for line in raw.decode().splitlines():
        sha, name = line.split("  ", 1)
        require(
            PIN.fullmatch(sha)
            and name not in out
            and name
            and not name.startswith("/")
            and ".." not in name.split("/")
            and Path(name).as_posix() == name,
            "manifest format",
        )
        out[name] = sha
    return out


def hosted(number, ticket, subject):
    require(
        type(number) is int
        and number > 0
        and OID.fullmatch(ticket["control"])
        and TRIAL.fullmatch(subject)
        and ticket["sha256"] == identity(ticket["assignment"]),
        "expected ticket and hosted session",
    )
    control = ticket["control"]
    config = ticket["assignment"]["trials"][subject]
    require(
        config["trial"] == subject
        and config["source"] == ticket["assignment"]["source"],
        "unrelated assignment",
    )
    run = artifacts.api(f"runs/{number}")
    require(
        run["id"] == number
        and run["head_sha"] == control
        and run["head_branch"] == "ci/proven-studies"
        and run["repository"]["full_name"]
        == run["head_repository"]["full_name"]
        == artifacts.REPO
        and run["triggering_actor"]["login"] == run["actor"]["login"] == "hculap"
        and run["path"] == ".github/workflows/study.yml"
        and run["run_attempt"] == 1
        and run["event"] == "push",
        "untrusted study run",
    )
    jobs = artifacts.api(f"runs/{number}/attempts/1/jobs?per_page=100")["jobs"]
    chosen = [job for job in jobs if job["name"] == f"session ({subject})"]
    require(
        len(chosen) == 1
        and sum(j["name"] == "registry" and j["conclusion"] == "success" for j in jobs)
        == 1,
        "expected one independent worker",
    )
    job = chosen[0]
    require(
        job["run_id"] == number
        and job["head_sha"] == control
        and job["status"] == "completed"
        and job["run_attempt"] == 1
        and "ubuntu-24.04" in job["labels"],
        "wrong or active worker",
    )
    item = artifacts.lookup(number, f"trial-{subject}-1")
    return {
        "run": number,
        "runCreated": run["created_at"],
        "runUrl": run["html_url"],
        "control": control,
        "worker": {
            k: job[k]
            for k in (
                "id",
                "name",
                "labels",
                "started_at",
                "completed_at",
                "conclusion",
            )
        },
        "artifact": item,
    }


def frames(local, remote, config):
    names = sorted(x.name for x in remote.glob("*.json"))
    require(
        names
        and names == sorted(x.name for x in local.glob("*.json"))
        and len(names) % 2 == 0,
        "unpaired remote exchange",
    )
    previous = None
    clocks = [0, 0]
    stream = []
    for i, name in enumerate(names):
        match = re.fullmatch(f"{i:04d}" + r"-([0-9a-f]{40})\.json", name)
        require(match, "unexpected frame ordering")
        tip = match[1]
        data = read(remote / name)
        require(
            data == read(local / name)
            and data
            == {
                "control": identity(config),
                "previous": previous,
                "version": 1,
                "trial": config["trial"],
                "worker": bool(i % 2),
                "sequence": i,
                "content": data["content"],
            },
            "wrong chain or frame",
        )
        for j, root in enumerate((local, remote)):
            clock = read(root / f"{i:04d}.clock")
            require(
                clock["id"] == tip
                and clock["frame"] == identity(data)
                and clock["monotonicNs"] >= clocks[j],
                "changed frame time or digest",
            )
            clocks[j] = clock["monotonicNs"]
        previous = tip
        stream.append(data["content"])
    return stream


def isolation(config, remote, executed):
    """Reconstruct the required failed writes and all permitted output mounts."""
    data = read(remote / "isolation.json")
    handoff = read(remote / "handoff.json")
    message = read(remote / "message.json")
    request = message["call"]["request"]
    operation = method(request)
    result = read(remote / "result.json")
    source = result["source"]
    name = config["project"]
    mode = config["profile"]
    if operation == "discovery" or "--help" in request.get("argv", []):
        mode = "plain"
    elif operation == "new":
        mode = "new"
    elif mode in ("t13", "t13-replay"):
        require(PIN.fullmatch(source), "missing trial projection")
        issuer = decode((remote / "issue.stdout").read_bytes())
        receipt = t13_receipt(
            remote.parents[2] / "state/operator/issued" / source / "receipt.json",
            issuer["receiptSha256"],
        )
        mode = "base" if receipt["readOnlyBase"] is True else "t13"
        require(
            issuer["decision"] == "ISSUED"
            and type(issuer["exit"]) is int
            and issuer["exit"] == 0
            and type(receipt["readOnlyBase"]) is bool
            and issuer["readOnlyBase"] is receipt["readOnlyBase"]
            and receipt["scopeSha256"] == issuer["scopeSha256"]
            and receipt["authoritySha256"]
            == issuer["grant"]["authoritySha256"]
            == executed["authority"]
            and receipt["trialId"] == config["trial"]
            and receipt["policySha256"] == config["policySha256"]
            and receipt["reviewSha256"] == config["reviewSha256"]
            and receipt["mode"]
            == ("replay" if config["profile"] == "t13-replay" else "issue"),
            "unrelated projection",
        )
    guest = "/work/guest"
    sealed = {
        "/work",
        "/work/operator",
        "/operator/controls",
        "/operator/controls/config.json",
        "/trusted",
        "/sdk",
        "/sdk/bin/proven",
        "/sdk/bin/proven-prepare",
        "/sdk/sdk.lock.json",
        "/result/message.json",
        "/result/handoff.json",
        "/result/mounts",
    }
    outputs = [guest + "/home", guest + "/cache", "/tmp"]
    app = grant = application = None
    active = mode not in ("plain", "new")
    if mode == "new":
        outputs.append(guest)
    else:
        sealed.add(guest)
    if active:
        require(PIN.fullmatch(source), "missing source")
        issued = "/work/operator/issued/" + source
        app = guest + "/" + name
        application = source
        if mode in ("t13", "base"):
            app = issued + "/project"
            sealed.update((issued, issued + "/scope", issued + "/receipt.json"))
        sealed.update((app, app + "/api.toml"))
        if mode != "base":
            outputs.append(app + "/out")
        if mode in ("operator", "t13", "base"):
            root = issued if mode == "operator" else issued + "/grant"
            grant = root + "/authority.json"
            local = remote.parents[2] / "state" / root.removeprefix("/work/")
            digest = artifacts.digest(local / "authority.json")
            plan = decode((local / "authority.json").read_bytes())
            application = identity(plan["reviewed"])
            require(
                executed["authority"] == digest
                and (local / "authority.sha256").read_bytes()
                == (digest + "\n").encode()
                and plan["application"] == app
                and plan["bundle"] == root + "/bundle"
                and plan["private"] == root + "/private"
                and plan["cliSha256"] == config["sdk"]["cliSha256"]
                and (mode != "operator" or application == source),
                "authority or app changed",
            )
            sealed.update((root, root + "/bundle", grant, root + "/authority.sha256"))
            if mode == "operator":
                sealed.update(
                    (
                        "/operator/controls/scope",
                        "/operator/controls/review",
                        root + "/bundle/operator/issuance.json",
                    )
                )
            else:
                sealed.update(
                    (
                        "/work/operator/policy",
                        "/work/operator/review",
                        root + "/bundle/operator/t13-issuance.json",
                    )
                )
            sealed.update(
                "/result/issue." + n
                for n in ("command.json", "metrics.json", "stdout", "stderr")
            )
            outputs.append(root + "/private")
    else:
        require(source is None, "foreign application")
    require(
        handoff
        == {
            "mode": mode,
            "messageSha256": identity(message),
            "source": source,
            "applicationSha256": application,
            "authoritySha256": executed["authority"],
        }
        and (grant is not None or executed["authority"] is None)
        and executed["cwd"] == (app or guest)
        and executed["timeout"] == config["commandSeconds"]
        and (remote / "mounts").read_bytes()
        == f"{mode}\n{name}\n{source or '-'}\n".encode()
        and type(data["uid"]) is int
        and data["uid"] > 0
        and data
        == {
            **handoff,
            "format": "proven.trial.isolation.v1",
            "uid": data["uid"],
            "sdkLockSha256": config["sdk"]["sdkLockSha256"],
            "application": app,
            "authority": grant,
            "denied": data["denied"],
            "writable": outputs,
        }
        and set(data["denied"]) == sealed
        and set(data["denied"].values()) <= {"EROFS", "EACCES"},
        "invalid isolation evidence",
    )


def command(config, remote, request, answer):
    executed = read(remote / "client.command.json")
    isolation(config, remote, executed)
    metrics = read(remote / "client.metrics.json")
    require(
        executed["image"] == config["sdk"]["cliSha256"]
        and executed["argv"] == ["/sdk/bin/proven", *request.get("argv", ["mcp"])]
        and metrics["exit"] == answer["code"]
        and metrics["timeout"] is False
        and metrics["elapsedNs"] > 0
        and (remote / "client.stderr").read_text() == answer["stderr"],
        "different SDK, status, command, or timing",
    )
    output = (remote / "client.stdout").read_text()
    if "mcp" in request:
        hand = request["handshake"]
        ordered = [hand[k] for k in ("initialize", "ready") if k in hand]
        ordered.append(request["mcp"])
        expected = [decode(m.encode()) for m in ordered]
        observed = [decode(m.encode()) for m in output.splitlines(keepends=True)]
        require(
            (remote / "mcp.stdin").read_text() == "\n".join(ordered) + "\n"
            and [m["id"] for m in expected if "id" in m]
            == [m["id"] for m in observed if "id" in m],
            "unpaired MCP",
        )
        output = [
            m for m in output.splitlines(keepends=True) if "id" in decode(m.encode())
        ][-1]
    require(output == answer["stdout"], "client saw a different response")


def bind(config, evidence, client, run):
    trial = config["trial"]
    stream = frames(client / "operator", evidence / "frames", config)
    ready = read(client / "ready.json")
    start = read(client / "start.json")
    end = read(client / "end.json")
    submitted = read(evidence / "submission.json")
    receipt = read(client / "receipt.json")
    require(
        stream[:4] == [{"open": identity(config)}, ready, start, {"running": trial}]
        and stream[-2:] == [submitted, receipt]
        and ready["job"] == str(run)
        and ready["ready"] == identity(config)
        and start == read(evidence / "started.json")
        and end["trial"] == trial
        and submitted["record"] == identity(end)
        and end["state"] == submitted["finish"]
        and end["source"] == identity(submitted["files"])
        and receipt["recorded"] == identity(submitted),
        "foreign session records",
    )
    if (client / "submission.json").exists():
        require(
            read(client / "submission.json") == submitted, "client submission mismatch"
        )
    budget = config["budget"]
    seconds = budget["activeSeconds"]
    if config["task"] == "T13":
        require(seconds == 7200 and budget["iterations"] == 30, "T13 limits")
    require(
        start["deadline"] == start["start"] + seconds * 10**9
        and ready["time"] <= start["start"] <= end["end"] <= start["deadline"]
        and 0 <= end["elapsedNs"] <= seconds * 10**9,
        "session clock",
    )
    count = len(end["observations"])
    require(
        count == receipt["attempted"] <= budget["toolCalls"]
        and len(stream) == 6 + 2 * count,
        "unrecorded tool calls",
    )
    iterations = 0
    elapsed = 0
    for n, record in enumerate(end["observations"], 1):
        packet, response = stream[2 * n + 2 : 2 * n + 4]
        folder = client / f"observation-{n:04d}"
        tool = read(folder / "clock.json")
        host = read(evidence / "counts" / f"{n}.json")
        iterations += int(tool["operation"] in ("check", "prove", "dev", "build"))
        require(
            tool == packet["meter"]
            and tool["ordinal"] == n
            and tool["iterations"] == iterations
            and elapsed <= tool["elapsedNs"] <= end["elapsedNs"]
            and all(
                tool[k] == record[k] == host[k]
                for k in ("request", "operation", "ordinal", "iterations")
            ),
            "meter discrepancy",
        )
        elapsed = tool["elapsedNs"]
        remote = evidence / "calls" / str(n)
        if "refusal" in packet:
            require(
                packet == read(folder / "denied.json")
                and packet["refusal"] == "model-boundary"
                and response == {"denied": identity(packet)}
                and not remote.exists(),
                "unbound local refusal",
            )
            answer = read(folder / "local-refusal.json")
        else:
            require(
                packet == read(folder / "request.json")
                and identity(packet["call"]) == tool["request"]
                and response["observation"] == identity(packet),
                "unrelated call",
            )
            answer = read(folder / "response.json")
            require(answer == response["response"], "changed observation")
            if remote.is_dir():
                require(
                    read(remote / "message.json")
                    == {
                        "configSha256": identity(config),
                        "call": packet["call"],
                        "files": packet["files"],
                    }
                    and read(remote / "result.json") == answer
                    and read(remote / "cost.json")["returncode"] == 0,
                    "execution transcript changed",
                )
                if answer["layer"] == "sdk":
                    command(config, remote, packet["call"]["request"], answer["answer"])
            else:
                require(
                    answer["layer"] == "operator" and answer["answer"]["code"] == 3,
                    "missing execution",
                )
        require(
            identity(answer) == record["response"]
            and record["exit"] == answer["answer"]["code"]
            and record["layer"] == answer["layer"],
            "different result",
        )
        if config.get("client") and config["task"] != "calibration":
            shown = view(packet.get("call"), answer)
            require(
                shown == read(folder / "display.json"),
                "different model-visible response",
            )
    require(
        iterations == receipt["iterations"] <= budget["iterations"], "iteration limit"
    )
    return {
        "trial": trial,
        "state": end["state"],
        "clock": start,
        "end": end["end"],
        "elapsedNs": end["elapsedNs"],
        "calls": count,
        "iterations": iterations,
        "frames": len(stream),
        "source": end["source"],
        "receipt": identity(receipt),
        "observations": identity(end["observations"]),
    }


def check(directory, ticket, cfg, record, session):
    idx = files(directory)
    total = idx.pop("checksums.txt")
    require(
        idx == entries((directory / "checksums.txt").read_bytes()),
        "archive member mismatch",
    )
    evidence = directory / "evidence"
    commit = record["control"]
    original = entries((evidence / "inputs.sha256").read_bytes())
    require(
        original == tracked(commit)
        and original["policy/assessments.json"] == ticket["sha256"],
        "wrong controller sources or assignment",
    )
    prepared = warm.enabled(cfg, original.get(warm.MARKER))
    require(
        (evidence / "warmup").is_dir() == prepared,
        "missing or unexpected preparation evidence",
    )
    source = read(evidence / "source.json")
    sdk = cfg["sdk"]
    require(
        source["assignment"] == cfg
        and source["controller"] == commit
        and source["sdk"] == sdk
        and source["job"] == f"gh-{record['run']}-1"
        and source["transfer"]["exit"] == 0
        and sdk["signed"] is True
        and source["recordsSha256"] == identity(files(evidence / "signed-release")),
        "wrong worker or unverified distribution",
    )
    require(record["worker"]["conclusion"] == "success", "worker failed")
    before = read(evidence / "before.json")
    require(
        artifacts.digest(evidence / "installed-manifest.json")
        == sdk["release"]["manifestSha256"]
        and artifacts.digest(evidence / "installed-sigstore.json")
        == sdk["release"]["bundleSha256"],
        "installed signature evidence differs",
    )
    require(
        before == read(evidence / "after.json")
        and all(
            before[key] == sdk[key]
            for key in ("cliSha256", "compilerSha256", "sdkLockSha256")
        )
        and before["sourceRevision"] == sdk["identity"]["revision"]
        and artifacts.digest(evidence / "sdk.lock.json") == sdk["sdkLockSha256"],
        "SDK drift",
    )
    result = {
        "format": "proven.trial.archive.v1",
        "assignment": identity(cfg),
        "acquisition": record,
        "files": len(idx),
        "manifest": total,
        "sdk": before,
        "candidate": None,
    }
    if cfg["profile"] == "t13-freeze":
        require(
            session is None and not (evidence / "started.json").exists(),
            "attempted model operation",
        )
    else:
        require(session is not None, "missing client measurements")
        result["candidate"] = bind(cfg, evidence, session, record["run"])
        if prepared:
            ready = read(session / "ready.json")["time"]
            result["preparation"] = warm.verify(cfg, directory, ready, command)
            if "preparationSha256" in cfg:
                preparation.receipt(cfg, result["preparation"], ready)
    return result


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--ticket", required=True, type=Path)
    cli.add_argument("--ticket-sha256", required=True)
    cli.add_argument("--run", type=int, required=True)
    cli.add_argument("--trial", required=True)
    cli.add_argument("--session", type=Path)
    cli.add_argument("--schedule", type=Path)
    cli.add_argument("--schedule-sha256")
    cli.add_argument("--out", type=Path, required=True)
    cli.add_argument("--retain-expanded", action="store_true")
    args = cli.parse_args()
    require(
        artifacts.digest(args.ticket) == args.ticket_sha256, "wrong external ticket"
    )
    ticket = read(args.ticket)
    info = hosted(args.run, ticket, args.trial)
    target = args.out.absolute()
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    write_once(target / "acquisition.json", canonical(info))
    artifacts.download(info["artifact"], target / "host")
    archive = target / "host/session.tar.zst"
    cfg = ticket["assignment"]["trials"][args.trial]
    with tempfile.TemporaryDirectory(dir=target) as scratch:
        review = (target if args.retain_expanded else Path(scratch)) / "review"
        library.unpack(archive, review, {"checksums.txt", "state", "evidence"})
        result = check(review, ticket, cfg, info, args.session)
        if cfg.get("client") is not None and cfg["task"] != "calibration":
            from toolchain.trials.client_receipt import verify

            result["client"] = verify(
                args.schedule, args.schedule_sha256, cfg, args.session
            )
    result["archiveSha256"] = artifacts.digest(archive)
    write_once(target / "authenticated.json", canonical(result))
    print(identity(result))


if __name__ == "__main__":
    main()
