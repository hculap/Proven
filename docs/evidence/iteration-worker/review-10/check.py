"""Offline digest-level review of fixed raw GitHub phase captures. No archive code, extraction or network."""

import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
PINS = "ab37cc0ac0305ffe2461a76b5a9c7c2a8957d1831a421c532a99ad1e5ac061f9"
SHA = re.compile("[0-9a-f]{64}")
SIGNED = "f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0"
SOURCE = "eb28db19e760a4a5729c2cd87b154959b521aa1c"
BIN = "bazel-out/k8-fastbuild/bin/"
APP = BIN + "app/"
ROLES = {
    "bodies": ["hello.rtb", "hello.rtg"],
    "theorem": ["hello.theorem"],
    "tests": ["hello.tests.theorem"],
    "verdict": ["hello.verdict"],
    "publish": ["hello"],
}
WORKERS = {"theorem": 1, "tests": 2, "verdict": 3}
SIX = {k for group in ROLES.values() for k in group}
CHECKED = {"theorem": 228, "tests": 179, "verdict": 322}
LANES = ("baseline", "change", "detail", "repeat", "broken", "repair")
OK = {"theorem": 0, "tests": 0, "bodies": 0, "verdict": 0, "publish": 0}
BROKEN = {"theorem": 1}


def must(ok, *reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    x = dict(pairs)
    must(len(x) == len(pairs), "duplicate field")
    return x


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(obj):
    return sha((json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode())


def get(folder, sub, record):
    phase = sub.startswith("phases/")
    older = sub == "phases/50876579650"
    status = "failure" if older else "success"
    lane = "phases" if phase else "cost"
    kind = "worker-study" if phase else "iteration-cost"
    archive = folder / ("worker-study.zip" if phase else "cost.zip")
    raw = archive.read_bytes()
    must(sha(raw) == record["archive"], "ZIP pin", sub)
    run = parse((folder / "run.json").read_bytes())
    must(
        run["id"] == record["run"]
        and run["head_sha"] == record["head"]
        and run["run_attempt"] == 1
        and run["event"] == "push"
        and run["head_branch"] == "feat/proven-native"
        and run["actor"]["login"] == "hculap"
        and run["repository"]["full_name"] == "hculap/Proven"
        and run["conclusion"] == status
        and run["path"] == f".github/workflows/{kind}.yml",
        "run",
        sub,
    )
    (job,) = parse((folder / "jobs.json").read_bytes())["jobs"]
    must(
        job["id"] == record["job"]
        and job["name"] == lane
        and job["conclusion"] == status
        and job["run_id"] == run["id"]
        and job["head_sha"] == run["head_sha"]
        and job["run_attempt"] == 1,
        "job",
        sub,
    )
    (art,) = [
        x
        for x in parse((folder / "artifacts.json").read_bytes())["artifacts"]
        if x["name"] == kind + "-1"
    ]
    must(
        art["id"] == record["id"]
        and art["workflow_run"]["id"] == run["id"]
        and art["workflow_run"]["head_sha"] == run["head_sha"]
        and art["size_in_bytes"] == len(raw)
        and art["digest"] == "sha256:" + record["archive"],
        "artifact",
        sub,
    )
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        must(
            z.namelist() == ["iteration.tar.zst"] and z.infolist()[0].file_size < 25 << 20,
            "ZIP shape",
        )
        inner = z.read("iteration.tar.zst")
    must(sha(inner) == record["payload"], "payload")
    payload = folder / ("worker-study.tar.zst" if phase else "iteration.tar.zst")
    must(inner == payload.read_bytes(), "local downloaded payload")
    with subprocess.Popen(
        ["/usr/bin/zstd", "--memory=128MB", "-qcd", str(payload)], env={}, stdout=subprocess.PIPE
    ) as stream:
        files = {}
        total = 0
        with tarfile.open(fileobj=stream.stdout, mode="r|", bufsize=65536) as tf:
            for m in tf:
                name = m.name.removeprefix("./")
                if m.isdir() and name == ".":
                    continue
                must(
                    name
                    and len(name) < 512
                    and all(k not in {"", ".", ".."} for k in name.split("/"))
                    and name not in files,
                    "member",
                    name,
                )
                if m.isdir():
                    continue
                total += m.size
                must(
                    m.isfile()
                    and not m.issparse()
                    and 0 <= m.size <= 80 << 20
                    and total <= 128 << 20
                    and len(files) < 512,
                    "member size/type",
                    name,
                )
                with tf.extractfile(m) as f:
                    data = f.read()
                must(len(data) == m.size, "short member")
                files[name] = data
        must(not stream.stdout.read().strip(b"\0") and stream.wait() == 0, "payload truncation")
    req = parse(files["request.json"])
    before = parse(files["before.json"])
    must(
        req["format"] == "proven.compiler.observations.v1"
        and req["releaseCredit"] is False
        and req["controller"] == record["head"]
        and req["run"] == f"gh-{record['run']}-1"
        and req["experiment"] == ("phase-07" if older else "phase-10" if phase else "0" + sub[-1]),
        "request",
    )
    must(
        before == parse(files["after.json"])
        and before["compilerSha256"] == SIGNED
        and before["sourceRevision"] == SOURCE
        and before["sdkLockSha256"] == sha(files["sdk.lock.json"]),
        "SDK",
    )
    sdk = req["sdk"]
    release = sdk["release"]
    lock = parse(files["sdk.lock.json"])
    manifest = parse(files["manifest.json"])
    must(
        sdk["signed"] is True
        and sdk["identity"]["run"] == 50803165632
        and sdk["identity"]["revision"] == SOURCE
        and release["tag"] == "sdk-v0.1.8-r9"
        and release["manifestSha256"]
        == sha(files["manifest.json"])
        == "2295dc8998733469ccd51adbff60fd544cd8c77a54d90f2c590d737b4c4831fb"
        and files["manifest.json"] == files["installed-manifest.json"]
        and sdk["archiveSha256"] == manifest["archive"]["sha256"]
        and sdk["sdkLockSha256"] == manifest["sdkLockSha256"] == before["sdkLockSha256"]
        and sdk["cliSha256"] == manifest["cliSha256"] == before["cliSha256"]
        and lock["origin"]["sourceRevision"] == SOURCE
        and lock["entries"]["lib/upstream/rattle/build/rattle"]["sha256"]
        == sdk["compilerSha256"]
        == SIGNED,
        "signed source and package pins",
    )
    del lock
    config = parse(files["control/plan.json"])
    must(
        pin(req) == config["request"]
        and parse(files["guest/invocation.json"])["argv"][-1] == sha(files["control/plan.json"]),
        "guest controls",
    )
    driver = SIGNED
    if phase:
        driver = parse(files["result/host.json"])["driverSha256"]
        must(
            driver != SIGNED
            and files["engineering/evidence/identity.sha256"].startswith(driver.encode() + b"  ")
            and driver.encode() in files["engineering/evidence/rebuild.log"]
            and config["inputs"]["profile-driver"] == driver,
            "driver",
        )
        if not older:
            trace = files["engineering/evidence/claims.sources"].decode().splitlines()
            fixed = {path: value for value, path in map(str.split, trace)}
            pulled = {
                path: value
                for value, path in map(
                    str.split, files["engineering/evidence/projection.sha256"].decode().splitlines()
                )
            }
            must(
                fixed == pulled
                and len(fixed) == 5
                and sha(files["engineering/evidence/claims.sources"])
                == "6c04d8826af920294557051872af32b84d61c5156c8b4d03485c50fed2944d42",
                "claims pin",
            )
            must(
                sha(files["engineering/evidence/source.patch"])
                == "da8def19bfac2d47598ce2d4c9ac17656f1858f1bf13cc34b066733c2e0c698c"
                and b"base::start_ticket_claims(ticket)"
                in files["engineering/evidence/source.patch"],
                "reset projection",
            )
    controls = {
        n[8:]: sha(v)
        for n, v in files.items()
        if n.startswith("control/") and n != "control/plan.json"
    }
    if phase:
        controls["profile-driver"] = driver
    must(
        controls == config["inputs"]
        and controls["edit.json"]
        == "a43d45132daeb613d4200ddec8c8fd454de668756e1f60fbb4c63b9a747f0035",
        "input inventory",
    )
    proc = parse(files["guest/process.json"])
    must(
        proc["exit"] == int(older)
        and proc["endNs"] - proc["startNs"] == proc["elapsedNs"]
        and all(
            sha(files["guest/" + port]) == proc[port + "Sha256"] for port in ["stdout", "stderr"]
        ),
        "guest process",
    )
    return files, {
        "sdk": before,
        "driver": driver,
        "controls": sha(files["control/plan.json"]),
        "members": len(files),
        "size": total,
        "roster": pin({k: sha(v) for k, v in files.items()}),
        "guestExit": proc["exit"],
        "request": sha(files["request.json"]),
    }


def parse_spawns(data):
    remaining = data.decode("utf8")
    decoder = json.JSONDecoder(object_pairs_hook=unique)
    start = 0
    while start < len(remaining):
        if remaining[start].isspace():
            start += 1
            continue
        row, start = decoder.raw_decode(remaining, start)
        if row.get("targetLabel") not in ("//app:hello", "//app:hello.tests"):
            continue
        role = row["mnemonic"].removeprefix("Rattle").lower()
        if role not in ROLES:
            continue
        if row["targetLabel"].endswith(".tests"):
            must(role == "theorem", "test mnemonic")
            role = "tests"
        yield role, row


def actions(files, stem, driver):
    path = f"result/{stem}/"
    commands = parse(files[path + "command.json"])
    must(commands["exit"] == 0 and commands["argv"][-1] == "//app:hello", "action command")
    output, rows, app, shared = {}, {}, {}, {}
    for role, row in parse_spawns(files[path + "spawns.json"]):
        must(
            role not in rows
            and row["cacheHit"] is False
            and row["status"] == ""
            and row["runner"] == "processwrapper-sandbox"
            and row["exitCode"] == 0
            and row["mnemonic"] == "Rattle" + ("Theorem" if role == "tests" else role.title()),
            "miss",
            role,
        )
        args = row["commandArgs"]
        rows[role] = row
        need = ROLES[role].copy()
        if role in WORKERS:
            need.append(need[0] + ".cache")
        must(sorted(row["listedOutputs"]) == sorted(APP + k for k in need), "products")
        tools = []
        for i in row["inputs"]:
            name = i["path"]
            d = i["digest"]["hash"]
            if i["isTool"]:
                tools.append((name, d))
                continue
            if name.startswith("app/"):
                must(app.setdefault(name[4:], d) == d, "source")
            elif not name.startswith(APP):
                must(shared.setdefault(name, d) == d, "mixed SDK")
        if role == "publish":
            must(
                not tools
                and args
                == ["/bin/bash", "-c", 'cp "$1" "$2"', "", APP + "hello.verdict", APP + "hello"],
                "publish",
            )
        else:
            must(tools == [(args[0], driver)], "tool", role, tools)
        for obj in row["actualOutputs"]:
            name = obj["path"]
            d = obj["digest"]
            must(
                name.startswith(APP)
                and name.removeprefix(APP) not in output
                and d["hashFunctionName"] == "SHA-256"
                and SHA.fullmatch(d["hash"])
                and int(d["sizeBytes"]) > 0,
                "output pin",
                name,
            )
            output[name.removeprefix(APP)] = d["hash"]
    must(
        rows.keys() == ROLES.keys()
        and output.keys() >= SIX
        and output["hello"] == output["hello.verdict"],
        "proof publication",
    )
    expected = {"verdict": {"hello.rtb", "hello.theorem"}, "publish": {"hello.verdict"}}
    for role, row in rows.items():
        used = {
            i["path"].removeprefix(APP): i["digest"]["hash"]
            for i in row["inputs"]
            if i["path"].startswith(APP)
        }
        must(used == {k: output[k] for k in expected.get(role, ())}, "edge", role)
    return (
        rows,
        output,
        app,
        shared,
        {
            "spawns": sha(files[path + "spawns.json"]),
            "roster": pin(output),
            "inputs": pin(app),
            "fixed": pin(shared),
            "products": {k: output[k] for k in sorted(SIX)},
            "members": len(output),
        },
    )


def compare_controls(sub, files, paths):
    old = sub == "phases/50876579650"
    data = {
        name.removeprefix("result/"): raw
        for name, raw in files.items()
        if name.startswith("result/")
    }

    def row(path):
        return parse(data[path + ".json"])

    profile = row("host")["driverSha256"]
    must(
        row("host")["tracerPid"] == 0 and set(row("host")["available"]) == set(range(4)), "workload"
    )
    groups = {}
    sources = {}
    markers = {}
    for command, label, args in [
        ("new", "new", ["new", "my-api", "--json"]),
        ("starter", "openapi", ["openapi", "--check", "--json"]),
        ("edited", "openapi", ["openapi", "--check", "--json"]),
    ]:
        c = row(command + "/command")
        reply = parse(data[command + "/stdout"])
        must(
            c["argv"] == ["/sdk/bin/proven", *args]
            and c["exit"] == reply["exit"] == 0
            and reply["command"] == label,
            "generator",
        )
        if command != "new":
            sources[command] = row(command + "/files")
            must(
                len(sources[command]) == 9
                and all(SHA.fullmatch(v) for v in sources[command].values()),
                "generation inputs",
            )
    must(
        {k for k in sources["edited"] if sources["edited"][k] != sources["starter"][k]}
        == {"specs/Lib.antt", "src/main.rt", "src/openapi.json", "src/witnesses.rt"},
        "edit",
    )
    for action, source in zip(paths, ["starter", "edited"], strict=True):
        must(
            action[2] == {k: v for k, v in sources[source].items() if k != "BUILD.bazel"},
            "application closure",
        )
    must(paths[0][3] == paths[1][3] and len(paths[0][3]) == 8047, "closure drift")
    patch = parse(files["control/edit.json"])
    must(
        list(patch["broken"]) == ["proofs/Lib.antt"]
        and patch["goal"] == "initial-returns-clause-examples",
        "goal",
    )
    expected = set()
    streams = {}
    pids = set()
    stop = 0
    expected_image = None
    common_cwd = None
    for label in LANES:
        observation = row(label + ".outputs")
        cfg = row(label + ".inputs")
        fail = label == "broken"
        direct = label == "detail"
        serial = label in ("baseline", "broken", "detail")
        active = ("theorem",) if fail else tuple(ROLES)
        start = observation["startedNs"]
        end = observation["finishedNs"]
        must(
            start > stop
            and end - start == observation["elapsedNs"] > 0
            and observation["releaseCredit"] is cfg["releaseCredit"] is False
            and serial is not observation["parallel"]
            and observation["outcomes"] == (BROKEN if fail else OK),
            "role outcome",
            label,
        )
        stop = end
        source = sources["starter" if label == "baseline" else "edited"]
        diff = {k for k in source if source[k] != cfg["source"][k]}
        must(
            source.keys() == cfg["source"].keys()
            and diff == ({"proofs/Lib.antt"} if fail else set()),
            "source",
            label,
        )
        predecessor = "change" if label in ("broken", "repair") else "baseline"
        need = {}
        if label != "baseline":
            for role, n in CHECKED.items():
                root = ROLES[role][0] + ".cache/"
                need[role] = {
                    k[len(root) :]: v for k, v in groups[predecessor].items() if k.startswith(root)
                }
                must(len(need[role]) == n, "member count", role, label)
        must(cfg["caches"] == need, "wrong cache predecessor", label)
        work = "/work/roles/" + ("detail" if direct else "active") + "/"
        mappings = {APP + k: work + k for k in SIX | {ROLES[r][0] + ".cache" for r in WORKERS}}
        must(cfg["mappings"] == mappings, "mappings", label)
        groups[label] = observation["files"]
        actual = groups[label]
        extras = {k: v for k, v in actual.items() if "/" in k}
        must(
            len(extras) == 729
            and all(SHA.fullmatch(v) for v in actual.values())
            and all(
                k.split("/")[0]
                in {"hello.theorem.cache", "hello.tests.theorem.cache", "hello.verdict.cache"}
                and all(part not in ("", ".", "..", "fault") for part in k.split("/"))
                for k in extras
            ),
            "extra records",
            label,
        )
        must(actual.keys() - extras.keys() == (set() if fail else SIX), "products", label)
        if not fail:
            fresh = paths[0 if label == "baseline" else 1][1]
            pairs = {
                r + "/" + APP + p: [actual[p], fresh[p]] for r, ks in ROLES.items() for p in ks
            }
            omitted = extras.keys() - fresh.keys()
            must(
                len(fresh) == 388
                and len(omitted) == 347
                and sum("/records/" in k and k.endswith(".decls.oantt") for k in omitted) == 346
                and "hello.verdict.cache/judged" in omitted,
                "fresh omissions",
            )
            conflicts = {k for k, v in fresh.items() if v != actual[k]}
            must(
                conflicts
                == (
                    {"hello.theorem", "hello.tests.theorem"}
                    if old and label in ("change", "repeat")
                    else set()
                ),
                "fresh conflict",
                label,
                conflicts,
            )
            must(actual["hello"] == actual["hello.verdict"], "publish")
            if not old or label == "baseline":
                must(row(label + ".comparisons") == pairs, "comparison log", label)
            else:
                must(label + ".comparisons.json" not in data, "unexpected historical comparison")
        clocks = {}
        for role in active:
            direct_call = role not in WORKERS or direct
            folder = label + "-" + role + "/"
            stdin = data[folder + "stdout"]
            stderr = data[folder + "stderr"]
            bases = paths[0][0][role]
            argv = [mappings.get(a, a) for a in bases["commandArgs"]]
            env = {el["name"]: el["value"] for el in bases["environmentVariables"]}
            if role in WORKERS:
                argv[argv.index("--threads") + 1] = "4"
                env["PROVEN_DECLS"] = "1"
                if direct:
                    env.update(PROVEN_PHASES="1", ANTT_CACHE_DEBUG="1")
                else:
                    argv.insert(1, "--proven-session-v1")
            expected.update(
                [
                    folder + n
                    for n in ("stdout", "stderr", "command.json" if direct_call else "session.json")
                ]
            )
            if direct_call:
                request = c = row(folder + "command")
                finish = request["stopNs"]
                must(c["exit"] == 0, "direct exit", label, role)
            else:
                request = row(folder + "session")
                finish = request["answeredNs"]
                offset = 3 if label == "repair" else 0
                sequence = {"baseline": 1, "change": 2, "repeat": 3, "broken": 4, "repair": 1}[
                    label
                ]
                key = str(WORKERS[role] + offset) + "-" + role
                directory = "sessions/" + key + "/"
                c = row(directory + "inputs")
                live = row(directory + "live")
                image = c["image"]
                if expected_image is None:
                    expected_image = image
                must(
                    c["sha256"] == profile
                    and c["kind"] == role
                    and image == expected_image
                    and len(image) == 5,
                    "role image",
                    role,
                )
                before = request["before"]
                after = request["after"]
                if sequence == 1:
                    must(key not in streams and live["pid"] not in pids, "worker recurrence")
                    pids.add(live["pid"])
                    streams[key] = {
                        "count": 0,
                        "stderr": bytearray(),
                        "pid": live["pid"],
                        "last": live,
                    }
                record = streams[key]
                must(
                    key == request["job"]
                    and record["count"] + 1 == sequence
                    and request["request"] == bytes([sequence]).hex()
                    and request["startNs"] <= request["sentNs"] <= finish,
                    "request",
                    label,
                    role,
                )
                must(
                    request["answer"] == stdin.hex()
                    and stdin == (b"" if fail else b"PV\x01" + bytes([sequence]))
                    and request["exit"] == (1 if fail else None)
                    and (after is None) == fail,
                    "handshake",
                    label,
                )
                must(
                    request["stderrSha256"] == sha(stderr)
                    and request["stderrOffset"] == len(record["stderr"])
                    and request["stderrBytes"] == len(stderr),
                    "capture",
                    label,
                )
                for sample in [before] if fail else [before, after]:
                    last = record["last"]
                    must(
                        sample["image"] == image
                        and all(sample[k] == live[k] for k in ("parent", "pid", "image", "start"))
                        and sample["parent"] == 1
                        and all(sample[k] >= last[k] for k in ("userTicks", "kernelTicks")),
                        "process history",
                        label,
                        role,
                    )
                    record["last"] = sample
                record["count"] += 1
                record["stderr"].extend(stderr)
                if fail:
                    must(
                        b"error: this hole needs " in stderr
                        and b" --> app/proofs/Lib.antt:9:41\n" in stderr
                        and b"initial-returns-clause-examples known = ?" in stderr
                        and stderr.rstrip().endswith(b"found 1 error"),
                        "wrong broken proof",
                    )
            if common_cwd is None:
                common_cwd = c["cwd"]
            must(
                c["argv"] == argv and c["cwd"] == common_cwd and c["environment"] == env,
                "invocation",
                label,
                role,
            )
            must(
                start <= request["startNs"] < finish <= end
                and finish - request["startNs"] == request["elapsedNs"],
                "clock",
                label,
                role,
            )
            clocks[role] = (request["startNs"], finish)
        if not fail:
            must(
                max(clocks["bodies"][1], clocks["theorem"][1]) <= clocks["verdict"][0]
                and max(clocks["verdict"][1], clocks["tests"][1]) <= clocks["publish"][0],
                "gate order",
                label,
            )
        markers[label] = {
            "workNs": observation["elapsedNs"],
            "times": {k: v[1] - v[0] for k, v in clocks.items()},
            "products": {k: actual[k] for k in sorted(actual.keys() - extras.keys())},
            "ancillary": pin(extras),
            "input": pin(cfg["source"]),
            "caches": pin(cfg["caches"]),
        }
    must(
        {p for p in data if p.split("/")[0].split("-")[0] in LANES and "/" in p} == expected,
        "incomplete role evidence",
    )
    must(len(streams) == len(pids) == 6, "job count")
    ledger = {}
    for key, record in streams.items():
        folder = "sessions/" + key + "/"
        end = row(folder + "end")
        must(
            end
            == {
                "aborted": False,
                "exit": int(key == "1-theorem"),
                "pid": record["pid"],
                "requests": record["count"],
                "stderr": sha(record["stderr"]),
                "unexpected": "",
            }
            and data[folder + "stderr"] == record["stderr"],
            "session close",
            key,
        )
        ledger[key] = end
    must(
        {k for k in data if k.startswith("sessions/")}
        == {
            "sessions/" + k + "/" + x
            for k in ledger
            for x in ["live.json", "inputs.json", "end.json", "stderr"]
        },
        "session roster",
    )
    controls = {
        "expired": ("02", [], "wrong session ticket"),
        "truncated": ("", [], "incomplete session"),
        "partial": (
            "01",
            ["--unproved"],
            "only a step that writes an unproved executable takes `--unproved`",
        ),
        "diagnostic": ("01", ["--trial"], "unsupported session arguments"),
    }
    for k, (req, options, text) in controls.items():
        denial = row("negative-" + k)
        must(
            denial
            == {
                "request": req,
                "argv": row("sessions/1-theorem/inputs")["argv"] + options,
                "stdout": "",
                "exit": 1,
                "stderr": "error: " + text + "\n",
            },
            "negative",
            k,
        )
    must(
        {k for k in data if k.startswith("negative-")}
        == {"negative-" + k + ".json" for k in controls},
        "negatives",
    )
    if old:
        must(
            "findings.json" not in data
            and files["guest/stderr"]
            .rstrip()
            .endswith(b"differs from fresh build bazel-out/k8-fastbuild/bin/app/hello.theorem"),
            "missing earlier failure",
        )
    else:
        must(
            row("findings") == {"failed": [], "releaseCredit": False} and not files["guest/stderr"],
            "hosted result",
        )

    def delta(one, two):
        return sorted(k for k in groups[one] if groups[one][k] != groups[two][k])

    must(
        not delta("repeat", "change")
        and not delta("repair", "detail")
        and bool(delta("repeat", "repair")) == old,
        "repeat identity",
    )
    broken = delta("broken", "change")
    must(
        broken
        == [
            "hello.theorem.cache/Rattle-hello-crate-" + k + ".oantt"
            for k in ["gathered", "link", "proofs", "theorems"]
        ],
        "broken changes",
        broken,
    )
    return {
        "records": markers,
        "sessions": ledger,
        "requests": sum(v["requests"] for v in ledger.values()),
        "negatives": sorted(controls),
        "partialWrite": broken,
        "changedItems": len(delta("change", "baseline")),
        "replayDifferences": delta("change", "detail"),
    }, groups


def audit(base):
    frozen = (HERE / "captures.json").read_bytes()
    must(sha(frozen) == PINS, "pins")
    captures = {}
    before = None
    reference = None
    for sub, record in parse(frozen).items():
        print("Reviewing", sub, file=sys.stderr, flush=True)
        files, receipt = get(base / sub, sub, record)
        signed = sub.startswith("probe/")
        controls = []
        for stem in (
            ["cold", "warm" if sub[-1] in "12" else "changed"]
            if signed
            else ["production", "independent"]
        ):
            a = actions(files, stem, receipt["driver"])
            receipt[stem] = a[-1]
            controls.append(a)
        if not signed:
            result, groups = compare_controls(sub, files, controls)
            receipt["independentReview"] = result
            if sub.endswith("50876579650"):
                before = groups
            else:
                reference = controls
                receipt["vsPhase7"] = {}
                for name, current in groups.items():
                    prior = before[name]
                    diff = sorted(k for k, v in current.items() if prior[k] != v)
                    must(
                        current.keys() == prior.keys()
                        and set(diff)
                        == (set() if name == "broken" else SIX - {"hello", "hello.verdict"}),
                        "cross phase",
                    )
                    receipt["vsPhase7"][name] = diff
        else:
            comparison = []
            for pristine, experiment in zip(controls, reference, strict=True):
                x, y = pristine[1], experiment[1]
                same = sorted(k for k in x if x[k] == y[k])
                must(
                    pristine[2] == experiment[2]
                    and x.keys() == y.keys()
                    and same == ["hello", "hello.verdict"],
                    "pristine comparison",
                    sub,
                )
                comparison.append(
                    {
                        "matched": same,
                        "otherProducts": sorted(SIX - set(same)),
                        "otherListed": len(x) - 6,
                    }
                )
            receipt["vsPhase10"] = comparison
        captures[sub] = receipt
        del files
    return captures


if __name__ == "__main__":
    print(json.dumps(audit(Path(sys.argv[1])), indent=2, sort_keys=True))
