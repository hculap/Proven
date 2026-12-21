"""Recompute the unsigned engineering breakdown from pinned, extracted receipts."""

import hashlib
import json
import sys
from pathlib import Path

PINS = {
    # GitHub run, SDK source, controller, transport digest and guest inventory.
    50910822209: (
        "769f88f940f47ae81dce288aae2d73da86b61bbe",
        "76be25c1483808ea8149130d34ad1eec824e5551",
        "f43f5d008c222f886594b700ab3b84b259b02d86a518001e38aea4b2290eb9f0",
        "7d76c7f6b16fa4beb9446fdfe49ae56454a0cd3bf6524c10cc97dafd0e081424",
    ),
    50906454302: (
        "36de0465457423175307d7b6aa598dfa0162bcdd",
        "af9adb1ac401f121d4799621652cb22dae85464f",
        "3c284a12e5d7c96b35986d926bb1dcfc2c78891a01b396112f3b67f631d6d6a3",
        "c8ca976936210dbc286304c672c8b9cec9a951d198075d715cc47448aea8b201",
    ),
    50898946730: (
        "a30007a53a1bb7b4430ced5825f6213518ef7db2",
        "2cd1c4522c92f5370afa245bf23267323827871f",
        "5174830a06560653329f66ffd7dc636c755df3471541ea8e073b65c600e32c33",
        "907872cb1161a217f671f088f2bd5e34fdba426975929db91da1f425c3d42886",
    ),
}
BASE = "eee3c86b892abc5eb9a128e11921536610202af91dea35a95346891c7e07100f"
EDITED = "a22fa292ef1c9a8f2de98392c51d701c8cb064edb74a3fd7c6c41a1f9cfcc9bc"
ROLES = ("graph", "upstream", "program") + ("graph", "program") * 3
APP = [("Bodies", "hello"), ("Theorem", "hello"), ("Theorem", "hello.tests")]
PUBLISH = [("Verdict", "hello"), ("Publish", "hello")]
RUNTIME = [(m, "runtime") for m in ("Interface", "Bodies", "Typing", "Contracts", "Theorem")]
RUNTIME.append(("Theorem", "runtime.tests"))


def need(test, what):
    if not test:
        raise ValueError(what)


def digest(path):
    need(path.resolve() == path and path.is_file(), path)
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def spawns(path):
    text = path.read_text().strip()
    decoder = json.JSONDecoder()
    entries = []
    pos = 0
    while pos < len(text):
        row, pos = decoder.raw_decode(text, pos)
        entries.append(row)
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return entries


def actions(path, label, elf):
    rows = spawns(path)
    observed = []
    for row in rows:
        mnemonic = row["mnemonic"].removeprefix("Rattle")
        target = row["targetLabel"]
        prefix = "//runtime:" if target.startswith("//runtime:") else "//app:"
        name = target.removeprefix(prefix)
        need(target == prefix + name and row["mnemonic"] == "Rattle" + mnemonic, "target")
        failed = label == "broken" and mnemonic == "Theorem"
        need(
            row["runner"] == "processwrapper-sandbox"
            and row["cacheHit"] is False and row["exitCode"] == int(failed)
            and row["status"] == ("NON_ZERO_EXIT" if failed else ""),
            "execution",
        )
        if mnemonic in ("Publish", "Verdict"):
            expected = "bazel-out/k8-fastbuild/bin/app/hello" + (".verdict" if mnemonic == "Verdict" else "")
            product, *others = row["actualOutputs"]
            if mnemonic == "Publish":
                need(not others, "unexpected publication")
            else:
                directory = expected + ".cache/"
                need(len(others) == 165 and all(
                    entry["path"].startswith(directory)
                    and entry["path"].endswith(".oantt")
                    and "/" not in entry["path"][len(directory):]
                    for entry in others
                ), "unexpected verdict products")
            need(product["path"] == expected and product["digest"]["hash"] == elf, "ELF")
        observed.append((mnemonic, name, row["metrics"]["executionWallTime"]))
    expected = APP + (PUBLISH if elf else []) + (RUNTIME if label == "baseline" else [])
    need(sorted((m, n) for m, n, _ in observed) == sorted(expected), "actions")
    return sorted(observed)


def review(store, run):
    source, controller, pin, inventory = PINS[run]
    directory = store / str(run)
    meta = read(directory / "run.json")
    need(
        meta["id"] == run and meta["head_sha"] == controller
        and meta["conclusion"] == "success" and meta["run_attempt"] == 1
        and meta["actor"]["login"] == meta["triggering_actor"]["login"] == "hculap"
        and meta["event"] == "push" and meta["head_branch"] == "feat/proven-native"
        and meta["path"] == ".github/workflows/iteration-rehearsal.yml",
        "run",
    )
    package = directory / "rehearsal-loopback"
    archive, = read(directory / "artifacts.json")["artifacts"]
    need(archive["digest"] == "sha256:" + pin and digest(package.with_suffix(".zip")) == pin, "ZIP")
    index = package / "iteration.sha256"
    need(digest(index) == inventory, "inventory")
    listed = set()
    for line in index.read_text().splitlines():
        sha, name = line.split("  ", 1)
        file = package / name
        need(file.is_relative_to(package) and file not in listed and digest(file) == sha, name)
        listed.add(file)
    need(listed == {p for p in (package / "iteration").rglob("*") if p.is_file()}, "roster")
    root = package / "iteration/evidence"
    sdk = read(root / "artifact.json")
    worker = read(root / "worker.json")
    need(worker["runId"] == f"gh-{run}-1" and worker["controller"] == controller, "worker")
    need(sdk["workflow_run"]["head_sha"] == source, "SDK")
    audit = read(root / "rust-peer-review.json")
    need(audit["releaseCredit"] is False and audit["signed"] is False, "engineering only")
    history = root / "native/broker/requests"
    requests = {}
    previous = None
    graph = None
    server = None
    for n, (role, (uid, sha)) in enumerate(zip(ROLES, audit["requests"], strict=True), 1):
        path = history / uid
        request = path / "command.json"
        row = read(request)
        need(digest(request) == sha and uid not in requests and row["invocation"] == uid, "command")
        need(row["role"] == role and row["sequence"] == n and row["previousSha256"] == previous, "chain")
        need(row["code"] == int(n == 7) and row["startNs"] < row["stopNs"], "status")
        need(row["server"] == (server or row["server"]) and row["server"]["pid"] > 1, "server")
        server = row["server"]
        for file, value in row["files"].items():
            need(digest(path / file) == value, file)
        if role == "graph":
            now = row["files"]["program.json"]
            need(graph in (None, now), "graph")
            graph = now
        if role == "upstream":
            upstream = spawns(path / "spawns.json")
            need(len(upstream) == 56 and all(
                r["cacheHit"] is True and r["runner"] == "disk cache hit" for r in upstream
            ), "upstream")
        requests[uid] = row
        previous = sha
    observed = {}
    seen = []
    private = package / "iteration/state/guest/my-api/out"
    need({p.name for p in private.iterdir()} == set(audit["runs"].values()), "run folders")
    digests = dict(audit["requests"])
    for label, elf in zip(("baseline", "edited", "broken", "repair"), (BASE, EDITED, None, BASE), strict=True):
        result = root / "result" / label
        view, call = read(result / "observed.json"), read(result / "command.json")
        need(view["runId"] == audit["runs"][label] and view["sha256"] == elf, "view identity")
        need(view["result"] == ("PROVED" if elf else "REJECTED") and call["exit"] == (0 if elf else 4), "decision")
        need(view["elapsedNs"] == audit["elapsedNs"][label] == view["completedNs"] - view["savedNs"], "clock")
        names = view["commands"]
        seen.extend(names)
        frames = [requests[key] for key in names]
        folder = private / view["runId"]
        build = folder / "build/link"
        detail = read(build / "iteration.json")
        state = read(folder / "state.json")
        need(detail["runId"] == state["runId"] == view["runId"] and detail["releaseCredit"] is False,
             "private snapshot")
        need(detail["commandSha256"] == digests[names[-1]]
             and detail["firstCommandSha256"] == digests[seen[2]]
             and detail["libraryCommandSha256"] == digests[seen[1]]
             and detail["inputsSha256"] == frames[-1]["inputsSha256"] == frames[0]["inputsSha256"],
             "action inputs")
        for key in (names[0], seen[1], names[-1]):
            item = requests[key]
            local = build / item["role"]
            need(digest(local / "command.json") == digests[key], "private request")
            for name, value in item["files"].items():
                need(digest(local / name) == value, "private action bytes")
        stages = [read(folder / name)["stage"] for name in state["checkerReceipts"]]
        need(stages == ["authorize", "authorize"] + (["prove"] if elf else []), "checker stages")
        if elf:
            record = read(folder / "bin/publication.json")
            need(record == state["proof"] and record["identity"] == elf and record["status"] == "PROVED"
                 and record["receipt"] == state["checkerReceipts"][-1]
                 and record["executable"] == "bin/hello", "publication")
            for product in (folder / "bin/hello", build / "products/hello", build / "products/hello.verdict"):
                need(digest(product) == elf, "published bytes")
        else:
            need(state["proof"] is None and not (folder / "bin").exists()
                 and not (build / "products").exists(), "no publication after refusal")
        order = [call["wallStartNs"]]
        for frame in frames:
            order.extend((frame["startNs"], frame["stopNs"]))
        order.append(call["wallStopNs"])
        need(order == sorted(order), "chronology")
        observed[label] = {
            "id": view["runId"], "elf": elf, "decision": view["result"],
            "input": detail["inputsSha256"], "snapshot": view["snapshot"], "stages": stages,
            "externalNs": view["elapsedNs"], "clientNs": call["elapsedNs"],
            "innerNs": {item["role"]: item["elapsedNs"] for item in frames},
            "otherNs": call["elapsedNs"] - sum(item["elapsedNs"] for item in frames),
            "spawns": actions(history / names[-1] / "spawns.json", label, elf),
        }
    need(seen == list(requests) and len(set(audit["runs"].values())) == 4, "run order")
    return {"controller": controller, "source": source, "releaseCredit": False, "graph": graph,
            "artifact": archive["id"], "sdkArtifact": sdk["id"], "review": digest(root / "rust-peer-review.json"),
            "pid": server["pid"], "measurements": observed}


if __name__ == "__main__":
    print(json.dumps({str(id_): review(Path(sys.argv[1]).resolve(), id_) for id_ in PINS}, indent=2, sort_keys=True))
