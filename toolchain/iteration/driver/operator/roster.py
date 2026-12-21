"""Offline-only generation plus read-only matching of a single pilot roster."""

import hashlib
import json
import re
from pathlib import Path

PHASES = ("cold", "changed", "broken", "repair", "control")
ORIGIN = {"changed": "cold", "broken": "changed", "repair": "changed"}
BIN = "bazel-out/k8-fastbuild/bin/"
APP = BIN + "app/"
DRIVER = BIN + "trusted/compiler"
LOGIC = BIN + "external/rattle+/bazel/checked_logic"
LINUX = BIN + "external/rattle+/bazel/checked_linux_logic"
TUNING = "glibc.malloc.top_pad=67108864:glibc.malloc.hugetlb=1:glibc.malloc.tcache_count=1000"
RELAY = "715fe9e59994a479520c1e680e929ff2950c0e77b20d58396e09fc6db3eb70c9"
COMPILER = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
GRAPH = "d77cc1ff3b97e7aa3d39ac75813b084a77b7204465b991a277dd80ff4f8e1a16"
FORMAT = "proven.rattle-action.v1"
ROLES = ("hello.theorem", "hello.tests.theorem", "hello.verdict")
PILOT = {
    "hello.rtb": ("bodies", "RattleBodies", "//app:hello"),
    "hello.theorem": ("theorem", "RattleTheorem", "//app:hello"),
    "hello.tests.theorem": ("theorem", "RattleTheorem", "//app:hello.tests"),
    "hello.verdict": ("verdict", "RattleVerdict", "//app:hello"),
}


def require(ok, message="unexpected pilot data"):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(
        obj, sort_keys=True, allow_nan=False, ensure_ascii=False, separators=(",", ":")
    ).encode()


def unique(pairs):
    values = dict(pairs)
    require(len(pairs) == len(values), "duplicate key")
    return values


def reject(_):
    raise ValueError("nonfinite number")


DECODER = json.JSONDecoder(object_pairs_hook=unique, parse_constant=reject)


def parse(data):
    return DECODER.decode(data.decode("utf8"))


def path_ok(path):
    return (
        re.fullmatch(r"[a-zA-Z0-9._+'/\-]{1,256}", path)
        and all(part not in ("", ".", "..") for part in path.split("/"))
        and "\\" not in path
    )


def spawns(data):
    require(0 < len(data) <= 128 << 20)
    text = data.decode("utf8")
    index = 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        row, index = DECODER.raw_decode(text, index)
        require(len(row["commandArgs"]) < 8192)
        yield row


def args(row):
    params = row["commandArgs"]
    label = row["targetLabel"]
    if row["mnemonic"] == "RattleLogic":
        preamble = "set -e\n"
        if label == "@@rattle+//bazel:checked_linux_logic":
            preamble += f"cp -RL {LOGIC}/. {LINUX}\nchmod -R u+w {LINUX}\n"
        else:
            require(label == "@@rattle+//bazel:checked_logic")
        require(params[:4] == ["/bin/bash", "-c", preamble + f'exec {DRIVER} "$@"', ""])
        return [DRIVER] + params[4:]
    if row["mnemonic"] in ("RattlePublish", "Genrule", "Action"):
        require(params[:2] == ["/bin/bash", "-c"])
        return []
    require(params[0] == DRIVER)
    return params


def classify(row):
    words = args(row)
    if not words:
        return None
    require(row["environmentVariables"] == [{"name": "GLIBC_TUNABLES", "value": TUNING}])
    require(words.count("--output") == 1 and words.count("--crate-name") == 1)
    output = words[words.index("--output") + 1]
    require(path_ok(output) and output.startswith(BIN) and output in row["listedOutputs"])
    role = ""
    if output.startswith(APP) or row["targetLabel"].startswith("//app:"):
        leaf = output.removeprefix(APP)
        require(PILOT.get(leaf) == (words[1], row["mnemonic"], row["targetLabel"]))
        require(words[words.index("--crate-name") + 1] == "hello")
        require(("--tests" in words) == (leaf == "hello.tests.theorem"))
        if leaf in ROLES:
            role = leaf
            require(sorted(row["listedOutputs"]) == [output, output + ".cache"])
    return {"argvSha256": sha(encode(words)), "primary": output, "role": role}


def entries(items, driver, size, tools=False):
    result = {}
    for item in items:
        path = item["path"]
        raw = item["digest"]
        digest, n = raw["hash"], int(raw["sizeBytes"])
        require(path_ok(path) and path not in result and 0 <= n < 1 << 30)
        require(raw == {"hash": digest, "sizeBytes": str(n), "hashFunctionName": "SHA-256"})
        require(re.fullmatch("[a-f0-9]{64}", digest))
        require(
            item
            == {
                "path": path,
                "digest": raw,
                "isTool": tools and path == DRIVER,
                "symlinkTargetPath": "",
            }
        )
        if path in (DRIVER, "trusted/observed"):
            require((digest, n) == (driver, size), "unapproved driver bytes")
            digest, n = "driver", 0
        result[path] = [digest, n]
    return result


def normalized(row, driver, size):
    require(row["runner"] == "processwrapper-sandbox" and row["cacheHit"] is False)
    require(type(row["exitCode"]) is int and row["exitCode"] in (0, 1))
    require(row["status"] == ("NON_ZERO_EXIT" if row["exitCode"] else ""))
    action = classify(row)
    inputs = entries(row["inputs"], driver, size, True)
    outputs = entries(row["actualOutputs"], driver, size)
    require((DRIVER in inputs) == bool(action))
    return {
        "action": action,
        "command": sha(encode(row["commandArgs"])),
        "mnemonic": row["mnemonic"],
        "label": row["targetLabel"],
        "environment": row["environmentVariables"],
        "exit": row["exitCode"],
        "listed": sorted(row["listedOutputs"]),
        "inputs": inputs,
        "outputs": outputs,
    }


def expand(roster, phase):
    for record in roster["views"][phase]["actions"]:
        row = dict(record)
        row["inputs"] = dict(roster["files"][i] for i in row["inputs"])
        require(len(row["inputs"]) == len(record["inputs"]))
        yield row


def match(roster, phase, data, driver, size):
    remaining = unique([(row["command"], row) for row in expand(roster, phase)])
    for raw in spawns(data):
        row = normalized(raw, driver, size)
        require(
            remaining.pop(row["command"], None) == row,
            "different action, arguments, inputs or outputs",
        )
    require(not remaining, "missing action")


def make(base):
    files = []
    ids = {}
    views = {}
    commands = {}
    for phase in PHASES:
        raw = (base / (phase + "-graph/program.json")).read_bytes()
        require(sha(raw) == GRAPH, "changed graph")
        graph = parse(raw)
        targets = {r["id"]: r["label"] for r in graph["targets"]}
        catalog = []
        app = parse((base / (phase + "-files.json")).read_bytes())
        for row in spawns((base / phase / "spawns.json").read_bytes()):
            record = normalized(row, RELAY, 1370)
            [query] = [r for r in graph["actions"] if r.get("arguments") == row["commandArgs"]]
            require(
                query["mnemonic"] == row["mnemonic"]
                and targets[query["targetId"]] == row["targetLabel"]
            )
            require(
                query.get("environmentVariables", [])
                == [
                    {"key": entry["name"], "value": entry["value"]}
                    for entry in row["environmentVariables"]
                ]
            )
            commands[record["command"]] = row["commandArgs"]
            indices = []
            for name, value in sorted(record["inputs"].items()):
                if name.startswith("app/"):
                    require(value[0] == app[name.removeprefix("app/")])
                key = (name, *value)
                if key not in ids:
                    ids[key] = len(files)
                    files.append([name, value])
                indices.append(ids[key])
            record["inputs"] = indices
            catalog.append(record)
        views[phase] = {"app": app, "actions": sorted(catalog, key=lambda a: a["command"])}
        if phase in ("cold", "changed"):
            fingerprint = {
                k.removeprefix(APP): v[0]
                for a in catalog
                for k, v in a["outputs"].items()
                if k.startswith(APP) and ".cache/" in k
            }
            require(fingerprint == parse((base / (phase + "-transit.json")).read_bytes()))
    result = {
        "format": FORMAT,
        "graph": GRAPH,
        "compiler": COMPILER,
        "files": files,
        "views": views,
        "commands": commands,
    }
    for phase in PHASES:
        match(result, phase, (base / phase / "spawns.json").read_bytes(), RELAY, 1370)
    return result


if __name__ == "__main__":
    base = Path(__file__).absolute().parent.parent
    roster = make(base / "data")
    output = encode(roster)
    (base / "pilot.json").write_bytes(output)
    print("pilot.json", sha(output), len(output), "bytes")
    for phase in PHASES:
        rows = list(expand(roster, phase))
        print(
            phase,
            len(rows),
            "spawns",
            sum(bool(a["action"]) for a in rows),
            "driver",
            sum(a["exit"] for a in rows),
            "failed",
            sum(b[1] for a in rows for b in a["inputs"].values()),
            "input bytes excluding driver",
        )


def scope(record):
    return {
        **record["action"],
        **{
            key: record[key] for key in ("inputs", "outputs", "listed", "exit", "mnemonic", "label")
        },
    }
